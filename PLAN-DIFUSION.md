# Plan de difusión — PcapAnalyzer (v2 · 24-oct-2026)

**Producto:** PcapAnalyzer 1.5.7 · descarga self-hosted · gratis y de código abierto (Apache 2.0)
**Compra:** https://sebaandrada6.gumroad.com/l/hspgx
**Landing (ES/EN, pública):** https://claude.ai/artifact/NAX5Yw8wfuP86odEKtS7uv
**Público:** sysadmins, MSPs y NOC de primer nivel. Gente que ya usa Wireshark y no
quiere perder media hora leyendo paquetes.

---

## 1. Estado: qué está listo y qué no

| | |
|---|---|
| Paquete 1.5.3 (MTU en túneles IPsec: paquetes fragmentados después de cifrar, ICMP «Fragmentation Needed» sobre el propio túnel, agujero negro PMTUD comprobado por flujo; 28 detectores) | ☑ subido a Gumroad el 2026-12-04 (sha256 de la descarga real verificado) y publicado en GitHub Releases (v1.5.3), porque Chrome bloquea la descarga desde Gumroad como «peligrosa» y desde GitHub no |
| Paquete 1.5.4 (arreglos: mDNS/LLMNR fuera de los avisos DNS, la IA sin «permitir contenido» ya no ve queries de URL en la información experta, tshark 4.0/4.2 en el agente, umbral mínimo de 5 retransmisiones para «crítico»; 28 detectores) | ☑ subido a Gumroad y publicado en GitHub Releases (v1.5.4) el 2026-12-07; sha256 de las dos descargas reales verificado |
| Paquete 1.7.0 (Wi-Fi ampliado: 4-way handshake fallido, roaming lento, velocidad baja, canal saturado; «Problemas detectados» clicable con vista guiada o técnica; exportación CSV y PNG; 51 detectores) | ☑ publicado en GitHub Releases (v1.7.0) el 2026-12-13; sha256 51039e97…996f, descarga de GitHub verificada |
| Paquete 1.6.0 (red inestable: STP, HSRP/VRRP, OSPF, bucles; VoIP; Wi-Fi; gráfica TCP; red o servidor; Decode As; descifrado HTTPS; qué ve la IA; servidor MCP; 48 detectores) | ☑ publicado en GitHub Releases (v1.6.0) y subido a Gumroad el 2026-12-13; sha256 7dcd3dff…868a, descarga de GitHub verificada |
| Paquete 1.5.9 (ejecutables disfrazados en descargas HTTP, comparación con una captura de referencia, certificados TLS sospechosos, SYN sin respuesta y RST al SYN-ACK, DHCP/RA piratas, pérdida de la propia captura, errores de inicio de sesión de Windows; 39 detectores) | ☑ publicado en GitHub Releases (v1.5.9) el 2026-12-09 y subido a Gumroad el 2026-12-12; sha256 2b4d340c…abcd0, descarga de GitHub verificada |
| Paquete 1.5.8 (acceso a la red: RADIUS, EAP y 802.1X; MTU de los túneles inferido, MSS sin ajustar dentro del túnel y paquetes DF mayores que el túnel; 33 detectores) | ☑ subido a Gumroad y publicado en GitHub Releases (v1.5.8) el 2026-12-09; sha256 904fdbfe…c65b, descarga de GitHub verificada |
| Paquete 1.5.7 (Wireshark 5.0: avisos de IKE con el nuevo nombre del protocolo y capturas comprimidas con zstd, `.zst`) | ☑ subido a Gumroad y publicado en GitHub Releases (v1.5.7) el 2026-12-08; sha256 de la descarga de GitHub verificado |
| Paquete 1.5.6 (privacidad: la IA sin «permitir contenido» ya no ve comentarios de paquete ni la información de procesos de Wireshark 5.0; «port unreachable» tardío como info; nginx con cabeceras de seguridad y contenedores endurecidos) | ☑ subido a Gumroad y publicado en GitHub Releases (v1.5.6) el 2026-12-08; sha256 de la descarga de GitHub verificado |
| Paquete 1.5.5 (arreglo: duración correcta en .pcapng guardados por Wireshark; gravedad en español en la demo) | ☑ subido a Gumroad y publicado en GitHub Releases (v1.5.5) el 2026-12-07; sha256 de las dos descargas reales verificado |
| Paquete 1.5.2 (privacidad: sin el interruptor de contenido la IA ya no puede usar filtros como oráculo del contenido, y apagarlo borra lo ya leído; documentación corregida) | ☑ subido a Gumroad el 2026-11-28 (sha256 verificado en el archivo que sirve Gumroad) |
| Paquete 1.5.1 (arreglo de privacidad: sin el interruptor de contenido la IA ya no ve los logins en claro de FTP/POP/IMAP/SMTP/Telnet ni los query strings de las URL) | ☑ subido a Gumroad el 2026-11-27 (sha256 verificado en el archivo que sirve Gumroad) |
| Paquete 1.5.0 (gratis, Apache 2.0; 27 detectores con seguridad, túneles y tormenta ARP; app en inglés según el navegador) | ☑ subido a Gumroad el 2026-11-20 a 0 € (sustituye al 1.4.1; sha256 verificado en el archivo que sirve Gumroad) |
| Paquete 1.4.1 (investigación con IA, 21 detectores, calidad de la captura, filtros reales de Wireshark sobre toda la captura), sin secretos ni datos internos | ☑ subido a Gumroad el 2026-11-17 (sustituye al 1.4.0; sha256 verificado en la descarga real) |
| Paquete 1.1.1 (arregla el inglés del modo demo) incluido en el 1.2.0 | ✔ |
| `docker compose` probado de punta a punta (22 comprobaciones) | ✔ en CI (`scripts/verify-bundle.sh`) |
| Landing bilingüe con el comando correcto (`./start.sh`) | ✔ versión 7 |
| Ficha de Gumroad alineada con el producto | ✔ |
| **Demo sin pagar ni registrarse** (https://pcap-analyzer-seven.vercel.app/#demo) | ✔ en producción, sin llamadas al backend |
| 5 capturas del producto real (`marketing/`) | ✔ |
| Vídeo/GIF de 20–30 s | ☐ lo graba el dueño con Kap (guion en §5) |
| Huella de la descarga real = paquete local | ☐ la comprueba el dueño (`shasum -a 256`) |
| **Compra de prueba completa** (pago → email → descarga → arranque) | ☐ sin hacer |
| Reglas de cada comunidad leídas | ☐ sin hacer |

**La compra de prueba es lo más importante antes de anunciar nada.** Crea un cupón de
descuento alto en Gumroad, cómprate el producto y comprueba que llega el email, que la
descarga funciona y que `./start.sh` arranca desde esa descarga. Si algo falla delante
del primer cliente real, no se recupera.

## 2. Correcciones respecto al plan anterior

- **Hacker News (Show HN) no encaja tal cual.** Las reglas oficiales piden que se pueda
  probar «ideally without barriers such as signups», dejan fuera las páginas de
  aterrizaje («Don't post landing pages») y prohíben pedir votos o comentarios a amigos.
  Un producto de pago con landing se arriesga a que lo marquen como fuera de tema. Solo
  tiene sentido enlazando a la demo sin registro (§3), no a la landing ni a Gumroad.
- **Reddit: las reglas NO están verificadas.** Reddit bloquea la lectura automática, así
  que el plan anterior se equivocó al dar por hecho que r/sysadmin tiene un día de
  autopromoción. **Lee la barra lateral y las reglas de cada subreddit antes de publicar**
  y, si prohíben vender, no publiques ahí.
- **Los textos prometían de más.** El diagnóstico con IA real necesita la clave del
  comprador (sin clave hay modo demo) y el comando de arranque ya no es
  `docker compose up` sino `./start.sh`. Los textos de §6 están corregidos.
- Pedir a conocidos que comenten sirve en LinkedIn, **no** en Hacker News.

## 3. Cómo se prueba sin pagar: demo web sin registro (hecha)

**https://pcap-analyzer-seven.vercel.app/#demo** — el panel real con el análisis de la
captura de ejemplo, sin cuenta y sin backend (son datos generados por el propio motor,
`scripts/make-demo-data.py`). Lo que **sí** puede hacer el visitante: recorrer métricas,
tablas, lista de problemas, abrir una conversación con su diagrama de flujo, cambiar
idioma y tema, y pulsar «Generar diagnóstico». Lo que **no**: subir capturas propias, la
consulta en lenguaje natural y el informe PDF (eso es la versión completa).

Dilo claro al enlazarla: el diagnóstico de la demo es **texto generado sin IA** (así lo
indica la propia página). No la presentes como IA real.

Opcional: publicar `sample.pcap` como descarga libre dentro de un artículo técnico, para
que el lector la abra en Wireshark y compare con lo que detecta la herramienta.

## 4. Calendario (hoy es sábado 24)

| Cuándo | Qué |
|---|---|
| **Sáb 24 – lun 26** | Preparación: compra de prueba, huella de la descarga, grabar el vídeo con Kap, leer reglas de cada canal, decidir si se sube el 1.1.1. (La demo y las capturas ya están.) |
| **Mar 27** · 8:30–10:00 | **LinkedIn** (post en español + vídeo). Responder cada comentario el mismo día. |
| **Mié 28** | **Indie Hackers** (post en inglés sobre cómo se construyó y qué problema resuelve). |
| **Jue 29** | **Reddit**: un único subreddit, el que sus reglas permitan; participa en comentarios, no solo publiques. |
| **Lun 2 nov** | Revisar métricas (§7) y decidir qué ajustar. |
| **Mar 3 nov** · ~15:00 UTC | **Show HN** enlazando a la **demo** (§3), no a la landing ni a Gumroad. Estar 3 horas disponible para responder. |

Mejor un canal bien trabajado cada día que cinco a la vez con prisas.
**Product Hunt** es una opción de segunda ola: está pensado para lanzamientos de producto
(verifica sus condiciones para productos de pago) y conviene prepararlo con una semana.

## 5. Material visual (lo que más convierte)

1. **3 capturas reales:** dashboard con problemas detectados, diagrama de flujo de una
   conversación, diagnóstico asistido. Servirán también de portada en Gumroad.
2. **Un vídeo/GIF de 20–30 s** con este guion:
   1. «Probar con la captura de ejemplo» → aparece el dashboard (18 problemas).
   2. Clic en «SYN respondido con RST inmediato» → se abre la conversación.
   3. Diagrama de flujo de esa conversación.
   4. «Generar diagnóstico» → qué pasa, causa probable, siguiente paso.
   5. «Exportar informe» (PDF).
   Para LinkedIn y X sube **MP4**; para Reddit y la landing, GIF.
3. Usa siempre la captura de ejemplo: nunca datos reales de nadie.

## 6. Textos

Sin emojis de viñeta: en una comunidad técnica restan credibilidad.

### LinkedIn (español)

> **Versión definitiva en castellano y en inglés: `marketing/linkedin.md`** (con gancho
> técnico, enlace a la demo y primer comentario). El texto de abajo es el borrador anterior.

```
He lanzado una herramienta que llevaba tiempo queriendo construir: PcapAnalyzer.

Analiza capturas de red (.pcap / .pcapng) y te da el primer diagnóstico en segundos:
qué falla, por qué y cuál es el siguiente paso. Está pensada para MSPs, sysadmins y NOC
de primer nivel que no quieren pasar media hora leyendo Wireshark paquete a paquete.

Qué hace:
- Detecta 28 tipos de problema, también de seguridad: bloqueos de firewall (SYN→RST), retransmisiones y ACK
  duplicados, pérdida y reordenamiento, ventana cero o llena, PMTUD, fragmentación,
  errores ICMP, DNS sin respuesta o lento, fallos TLS, túneles VPN e IPs duplicadas.
- Investigación con IA que aplica filtros reales y mira los flujos, con evidencia clicable y chat de seguimiento. Usa tu propia clave de
  Anthropic; sin clave hay un modo demo.
- Filtros de visualización estilo Wireshark en la lista de paquetes.
- Informe PDF, interfaz en español e inglés, modo claro y oscuro.

Lo importante: se ejecuta en tu propia máquina con Docker (./start.sh). Las capturas,
que suelen llevar datos sensibles, no salen de tu equipo. Si activas la IA, a Anthropic
solo llegan los metadatos que consulta (IPs, nombres DNS, puertos), y el contenido de
los paquetes solo si lo permites. Nunca el pcap.

Gratis y de código abierto (Apache 2.0), self-hosted.
https://sebaandrada6.gumroad.com/l/hspgx

Puedes verla funcionando sin registrarte (con una captura de ejemplo):
https://pcap-analyzer-seven.vercel.app/#demo

Si haces troubleshooting de redes, me interesa saber qué echas en falta.
```

### Post en inglés (Indie Hackers / Reddit si las reglas lo permiten)

```
I built a self-hosted pcap analyzer that gives you a first diagnosis in seconds

I kept scrolling through Wireshark packet by packet for routine troubleshooting, so I
built PcapAnalyzer: drop in a .pcap/.pcapng (gzip too) and it tells you what is wrong,
why, and what to check next.

- 51 detectors, security included: firewall blocks (SYN→RST), retransmissions, duplicate ACKs, loss and
  reordering, zero/full window, PMTUD black holes, IP fragmentation, ICMP errors,
  unanswered/slow DNS, HTTP errors and slow responses, DHCP failures, TLS handshake
  failures and obsolete TLS versions, VPN tunnel problems, duplicate IPs.
- Capture quality first: frames duplicated by a mirror port are left out instead of
  showing up as retransmissions, and one-way or truncated captures are flagged.
- AI investigation with tools over the capture (real filters, stream detail, statistics), evidence you can click and a follow-up chat. You bring your own
  Anthropic key; without one it runs a demo mode with simulated output.
- Wireshark-style display filters on the packet list.
- Wireshark-style views, PDF report, EN/ES UI, light/dark.

It runs on your machine (docker compose, one script). Captures stay on your machine
(kept encrypted for up to 60 minutes while you investigate, then deleted). If you enable
the real AI, the model gets the metadata its tools return (IPs, DNS names, ports; packet
content only if you allow it), never the raw pcap.

Free and open source (Apache 2.0), self-hosted: https://sebaandrada6.gumroad.com/l/hspgx
You can see it working with a sample capture, no sign-up: https://pcap-analyzer-seven.vercel.app/#demo
(the demo's diagnosis text is generated without AI, and says so)

Happy to discuss the detection engine, how it parses captures (tshark, streaming), or
what you would add.
```

### Show HN (enlazando a la demo, §3)

Título: `Show HN: PcapAnalyzer – self-hosted pcap analyzer with a first-pass diagnosis`
(gratis y de código abierto: dilo en el primer comentario).
Enlazar a la **demo**, no a la landing ni a Gumroad. Primer comentario: qué problema
resuelve, decisiones técnicas (tshark en streaming, no pyshark; la IA solo recibe un
los metadatos que consultan sus herramientas, no el pcap), limitaciones honestas, y que
es gratis y Apache 2.0. Añade que no está afiliado a Wireshark.

### Artículo técnico (dev.to / LinkedIn / blog) — para posicionarte, no para vender

*«Cómo reconocer un firewall que bloquea en un pcap: el patrón SYN→RST en 5 ms»*, con el
ejemplo real de la captura de muestra. Enseña a verlo a mano en Wireshark
(`tcp.flags.syn==1`, `tcp.flags.reset==1`) y, al final, una mención discreta a la
herramienta. Enlaza la captura de ejemplo como descarga libre (§3-C).

## 7. Qué se mide

**Ventas, no visitas.** Gumroad muestra visitas a la ficha y de dónde llegan, así que
mira qué canal trae visitas **y** ventas.
Regla práctica (mía, no un dato): si tras unas 200 visitas a la ficha no hay ninguna
compra, el problema es la oferta o el mensaje, no la difusión: toca revisar portada,
primera frase y precio, no publicar más.
Objetivo realista del primer mes: **unas 5–10 ventas**. Un producto de nicho, sin
audiencia previa y a 5 € arranca despacio; con 1–2 ya se valida que alguien paga.

## 8. Antes de publicar cada día

- [ ] Política de privacidad y aviso legal visibles en la demo (`#privacidad`) y enlazados
      desde la landing; variables `VITE_LEGAL_*` puestas en Vercel.
- [ ] Ficha de Gumroad con la nota de marca (Wireshark no está afiliado) y el descargo.

- [ ] Compra de prueba hecha y descarga verificada.
- [ ] Leídas las reglas del canal de ese día.
- [ ] El enlace que compartes es el correcto y abre bien en el móvil.
- [ ] Hay un medio de soporte visible (email de contacto en la ficha de Gumroad).
- [ ] Tienes 2–3 horas libres para contestar sin retrasos.
