# Publicación de LinkedIn — castellano e inglés

> **Estado (14-dic-2026):** el 14-dic se publicó en LinkedIn el post de novedades
> (27 → 51 detectores; texto en la carpeta del proyecto, `difusion/linkedin-es-update.txt`).
> Este texto de lanzamiento no consta como publicado; con el de novedades ya fuera,
> la versión en castellano sobra. Ver `PLAN-DIFUSION.md`.

Texto plano, sin emojis de viñeta. Las dos primeras líneas son lo único que se ve antes de
«ver más»: por eso empiezan con el gancho técnico y no con «lanzamiento».

**Imagen o vídeo recomendados:** `03-diagrama-de-flujo-es.jpg` (el SYN y el RST a 5 ms) para la
versión en castellano; `05-panel-en-oscuro.jpg` para la inglesa. Mejor aún, el vídeo de 20–30 s
en MP4 subido directamente a LinkedIn.

---

## Castellano

```
Un firewall que rechaza una conexión (o un puerto cerrado) deja una firma muy concreta en una captura de red: un SYN y, 5 milisegundos después, un RST. Sin SYN-ACK en medio.

Verlo en Wireshark es cuestión de saber qué buscar. Encontrarlo entre decenas de miles de paquetes, con el cliente esperando, es otra historia.

Por eso he hecho PcapAnalyzer: subes un .pcap o .pcapng (también .gz) y te dice qué falla, por qué y qué mirar después.

Lo que hace:
- Detecta 51 tipos de problema, también de seguridad: bloqueos de firewall (SYN→RST), retransmisiones y ACK duplicados, pérdida y reordenamiento, ventana cero o llena, PMTUD, fragmentación, errores ICMP, DNS sin respuesta o lento, fallos TLS, túneles VPN e IPs duplicadas.
- Investigación con IA: la IA aplica filtros reales, mira los flujos y las estadísticas, y entrega veredicto, hallazgos con evidencia (paquetes y filtros clicables), causa probable y qué hacer. Después le preguntas lo que falte. Con tu propia clave de Anthropic; sin clave funciona en modo demo, con texto generado sin IA.
- Filtros estilo Wireshark sobre la lista de paquetes, colores, exportación CSV e información experta.
- Informe en PDF, interfaz en español e inglés, tema claro y oscuro.

Se ejecuta en tu máquina con Docker, con un solo comando (./start.sh). Las capturas, que suelen llevar credenciales y datos de clientes, no salen de tu equipo. Si activas la IA, a Anthropic llegan los metadatos que consulta (IPs, MACs, puertos, nombres DNS, SNI de TLS, host y ruta HTTP), y el contenido de los paquetes solo si lo permites. Nunca el pcap.

Gratis y de código abierto (Apache 2.0).

Demo sin registro, con una captura de ejemplo:
https://pcap-analyzer-seven.vercel.app/#demo

Código y descarga:
https://github.com/sebaandrada-cell/PcapAnalyzer/releases/latest

Si haces troubleshooting de redes, me interesa saber qué detector echas en falta.

#redes #sysadmin #wireshark #troubleshooting #MSP
```

## English

```
A firewall that rejects a connection (or a closed port) leaves a very specific signature in a packet capture: a SYN and, 5 milliseconds later, a RST. No SYN-ACK in between.

Spotting it in Wireshark is a matter of knowing what to look for. Finding it among tens of thousands of packets, with the customer waiting, is another story.

That is why I built PcapAnalyzer: you upload a .pcap or .pcapng (gzip works too) and it tells you what is failing, why, and what to check next.

What it does:
- Detects 51 kinds of problem, security included: firewall blocks (SYN→RST), retransmissions and duplicate ACKs, loss and reordering, zero or full window, PMTUD black holes, IP fragmentation, ICMP errors, unanswered or slow DNS, TLS failures, VPN tunnel issues and duplicate IPs.
- AI investigation: the AI applies real filters, looks at streams and statistics, and delivers a verdict, findings with evidence (clickable packets and filters), the likely cause and what to do. Then you ask whatever is missing. It uses your own Anthropic key; without one it runs in a demo mode with text generated without AI.
- Wireshark-style display filters on the packet list, colouring, CSV export and expert information.
- PDF report, Spanish and English interface, light and dark theme.

It runs on your own machine with Docker, with a single command (./start.sh). Captures, which often hold credentials and customer data, do not leave your computer. If you turn on the AI, Anthropic gets the metadata it queries (IPs, MACs, ports, DNS names, TLS SNI, HTTP host and path), and packet content only if you allow it. Never the pcap.

Free and open source (Apache 2.0).

Demo with a sample capture, no sign-up:
https://pcap-analyzer-seven.vercel.app/#demo

Code and download:
https://github.com/sebaandrada-cell/PcapAnalyzer/releases/latest

If you troubleshoot networks, I would like to know which detector you are missing.

#networking #sysadmin #wireshark #troubleshooting #MSP
```

---

## Primer comentario (opcional)

Si prefieres no poner los enlaces en el cuerpo del post, déjalos en el primer comentario.
Hay quien lo hace porque se dice que LinkedIn reduce el alcance de los posts con enlaces
externos; no está comprobado, pruébalo con el primero y mira las impresiones.

```
Demo sin registro: https://pcap-analyzer-seven.vercel.app/#demo
Código y descarga: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/latest
```
