# PcapAnalyzer desde tu asistente IA (MCP)

PcapAnalyzer puede funcionar como servidor MCP local. Tu asistente (Claude Desktop,
Claude Code u otro cliente MCP) le pasa la ruta de una captura que está en tu equipo
y recibe lo mismo que ves en la web: el resumen, los límites de la captura y los
avisos de los detectores con su evidencia. Desde ahí puede bajar a conversaciones,
paquetes y la gráfica TCP de una conexión.

## Qué sale de tu equipo

- La captura no sale. El servidor la lee donde está y no la sube a ningún sitio.
- Lo que devuelven las herramientas sí lo ve tu asistente y, por tanto, su proveedor
  de IA: direcciones IP, nombres de host, consultas DNS, puertos y los avisos.
- El contenido de los paquetes (payloads, cuerpos HTTP, queries de las URL,
  comentarios de paquete, credenciales y nombres de red Wi-Fi) queda oculto por defecto, con las mismas
  reglas que la investigación con IA de la web. Solo se ve si arrancas el servidor
  con `--allow-content`. El asistente no puede activarlo por su cuenta.

## Instalación

Hace falta Python 3.10 o posterior y tshark (viene con Wireshark).

```bash
cd /ruta/a/PcapAnalyzer/backend
python3.12 -m venv .venv-mcp
.venv-mcp/bin/pip install -r requirements-mcp.txt
```

Si tu Python es más antiguo (el de macOS es 3.9), con `uv` sirve igual:

```bash
cd /ruta/a/PcapAnalyzer/backend
uv venv --python 3.12 .venv-mcp
uv pip install --python .venv-mcp/bin/python -r requirements-mcp.txt
```

## Conectarlo a Claude Desktop

Añade esto a `claude_desktop_config.json` (en macOS,
`~/Library/Application Support/Claude/claude_desktop_config.json`) y reinicia
Claude Desktop. Cambia las rutas por las tuyas:

```json
{
  "mcpServers": {
    "pcapanalyzer": {
      "command": "/ruta/a/PcapAnalyzer/backend/.venv-mcp/bin/python",
      "args": ["-m", "app.mcp_server", "--root", "/ruta/a/tus/capturas"],
      "env": { "PYTHONPATH": "/ruta/a/PcapAnalyzer/backend" }
    }
  }
}
```

## Conectarlo a Claude Code

```bash
claude mcp add --env PYTHONPATH=/ruta/a/PcapAnalyzer/backend --transport stdio pcapanalyzer -- /ruta/a/PcapAnalyzer/backend/.venv-mcp/bin/python -m app.mcp_server --root /ruta/a/tus/capturas
```

`--transport stdio` va entre `--env` y el nombre a propósito: si el nombre va justo
después de `--env`, algunas versiones de Claude Code lo leen como otra variable.

## Opciones

| Opción | Qué hace |
| --- | --- |
| `--root CARPETA` | Solo lee capturas dentro de esa carpeta. Se puede repetir. Sin ella, cualquier archivo que tu usuario pueda leer. |
| `--allow-content` | Deja ver el contenido de los paquetes. Desactivado por defecto. |
| `--lang en` | Avisos en inglés (por defecto, español). |

Si tshark no está en el `PATH`, añade `"TSHARK_PATH": "/ruta/a/tshark"` en `env`.
El tamaño máximo de captura es el de la web (`MAX_UPLOAD_MB`, 200 MB por defecto), y
el servidor recuerda las últimas 8 capturas analizadas (`MCP_MAX_CAPTURES`).

## Herramientas

| Herramienta | Para qué |
| --- | --- |
| `analyze_capture` | Analiza un `.pcap`/`.pcapng` (también `.gz` o `.zst`) y devuelve un `capture_id`, el resumen, la calidad de la captura y los avisos. Admite reglas «Decode As». |
| `capture_overview` | Todo lo calculado: conversaciones, top talkers, túneles, DNS, TLS, HTTP, DHCP, información experta de Wireshark. |
| `filter_packets` | Paquetes con un filtro de visualización y los campos que pidas. |
| `stream_detail` | Una conversación TCP o UDP paso a paso, con RTT y retransmisiones. |
| `statistics` | Estadísticas de tshark: conversaciones, endpoints, E/S, jerarquía de protocolos, DNS, tiempos de respuesta. |
| `follow_stream` | El contenido de una conversación (solo con `--allow-content`). |
| `tcp_stream_graph` | Qué frena una conexión TCP: pérdidas, ventana del receptor o el emisor. |
| `protocol_reference` | Notas de protocolo para que el asistente no improvise. |

Todas son de solo lectura: no modifican la captura ni nada de tu equipo.

## Prueba rápida

Con la captura de ejemplo del repositorio, pide a tu asistente:

> Analiza /ruta/a/PcapAnalyzer/frontend/public/sample.pcap con PcapAnalyzer y dime qué falla.
