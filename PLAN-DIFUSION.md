# Plan de difusión — PcapAnalyzer (v7 · 29-dic-2026)

**Producto:** PcapAnalyzer 1.12.0 · self-hosted · gratis (0 €) y de código abierto (Apache 2.0)
**Código y descarga:** https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.12.0
(enlace preferente: Chrome marca la descarga de Gumroad como «peligrosa» y la de GitHub no)
**Ficha en Gumroad (0 €):** https://sebaandrada6.gumroad.com/l/hspgx
**Landing (ES/EN):** https://pcap-analyzer-seven.vercel.app/landing (copia anterior, con un aviso que lleva a la nueva: https://claude.ai/artifact/NAX5Yw8wfuP86odEKtS7uv)
**Demo sin registro:** https://pcap-analyzer-seven.vercel.app/#demo
**Público:** sysadmins, MSPs y NOC de primer nivel. Gente que ya usa Wireshark y no
quiere perder media hora leyendo paquetes.

No hay nada que vender: el objetivo es que lo prueben, que abran issues y que lleguen
capturas reales con las que afinar los detectores.

---

## 1. Estado de cada canal

| Canal | Estado |
|---|---|
| **Show HN** | ☑ Ya publicado hacia el 22-nov-2026 por la cuenta `sebaandrada` («27 problem detectors», 162 puntos, 24 comentarios): https://news.ycombinator.com/item?id=50594132. **No repetir**: un nuevo envío de la misma URL es un duplicado. Decisión del dueño (14-dic): no hacer Show HN de la 1.7.0; HN queda para una versión con cambios grandes, dentro de unos meses. |
| **LinkedIn, post de novedades** (27 → 51 detectores, lista de novedades desde noviembre) | ☑ Publicado por el dueño el 14-dic-2026, con 3 capturas de la vista guiada/técnica. |
| **LinkedIn, post de lanzamiento 1.7.0** (`marketing/linkedin.md`) | ☐ Sin confirmar que se haya publicado. Con el post de novedades ya fuera, probablemente sobra; si se usa, que sea para otro público (la versión en inglés). |
| **r/msp** | ☑ Publicado por el dueño el 15-dic-2026 como comentario en el hilo semanal «Weekly Promo and Webinar Thread» (texto de la 1.7.0). El siguiente, si lo hay, también en el hilo semanal y no antes de una o dos semanas. Lo publica el dueño: Reddit bloquea a Claude (tanto en Chrome como en el navegador integrado). |
| **LinkedIn, post de la 1.9.0** (firewall, dos puntos de captura, avisos con su prueba) | ☑ Publicado por el dueño el 23-dic-2026: un solo post en inglés y castellano, con 3 capturas. Sustituye al que estaba previsto para el 12-ene. |
| **r/msp, herramientas de firewall** | ☐ Propuesto para la semana del 18-ene-2027, en el hilo semanal. Hay borrador; falta el visto bueno del dueño. |
| **r/selfhosted** | ☐ Desde el 21-ene-2027 el proyecto cumple tres meses (repo creado el 21-oct-2026). Según una web de terceros, hasta entonces solo cabe en el «New Project Megathread»: leer las reglas en Reddit antes de publicar. |
| **Wiki de Wireshark, página Tools** | ☐ Pedir permiso de edición con una cuenta de GitLab: https://wiki.wireshark.org/HowToEdit |
| **r/sysadmin** | Solo respuestas útiles en hilos donde alguien pregunte por análisis de capturas; nada de posts propios. |
| **Indie Hackers / dev.to / artículo técnico** | ☐ Opcional, sin fecha (§5). |
| **Product Hunt** | ☐ Segunda ola, sin fecha. Prepararlo con una semana. |

Los textos aprobados de cada canal están en la carpeta del proyecto (`difusion/*-1.7.0.txt`,
`difusion/linkedin-es-update.txt`, `difusion/linkedin-1.9.0/`) y en `/Users/sebas/Downloads/` en el Mac. Claude nunca
publica en nombre del dueño: le da el texto y él lo publica.

## 2. Lo que ya está listo

| | |
|---|---|
| Paquete 1.12.0 (71 detectores), `.tar.gz` y `.zip`, en GitHub Releases y Gumroad | ☑ 29-dic-2026, sha256 `3670a7a3…9c06` y `55c5d247…1e07`, descarga de GitHub verificada |
| Ficha de Gumroad a 0 €, con descripción, detalles de versión y portadas | ☑ |
| Landing bilingüe con «Descargar gratis» apuntando a GitHub Releases | ☑ |
| Demo web sin registro y sin backend, en la 1.12.0 | ☑ |
| Política de privacidad y aviso legal en la demo (`#privacidad`) | ☑ |
| `docker compose` probado de punta a punta (`scripts/verify-bundle.sh`) | ☑ en CI |
| Capturas del producto (`marketing/`, carpeta del proyecto) y vídeo/GIF de 20 s | ☑ |
| Nota de marca (no afiliado a Wireshark) y descargo en la ficha de Gumroad | ☑ en la descripción de la 1.10.0 |

## 3. Lecciones de los canales

- **Hacker News**: las reglas piden que se pueda probar «ideally without barriers such
  as signups» y prohíben pedir votos o comentarios a conocidos. Enlazar al repo o a la
  demo, nunca a la landing. Títulos de 80 caracteres como máximo. Y una misma URL solo
  se envía una vez.
- **Reddit**: las reglas de cada subreddit no se pueden leer de forma automática. Leer la
  barra lateral antes de publicar y, en r/msp, limitarse al hilo semanal de promoción.
- **No prometer de más**: el diagnóstico con IA real necesita la clave de Anthropic del
  usuario (sin clave hay un modo demo con texto generado sin IA, y así hay que decirlo).
  El arranque es `./start.sh`, no `docker compose up`.
- **Qué ve la IA**, dicho con precisión: nunca el pcap. Con «Permitir contenido» apagado
  (por defecto), ve los metadatos que devuelven sus herramientas: IPs, MACs, puertos,
  nombres DNS, SNI de TLS y host y ruta HTTP. El contenido de los paquetes, solo si el
  usuario lo permite. No decir «solo un resumen JSON» ni «solo IPs, DNS y puertos».
- **LinkedIn**: un solo post con los dos idiomas, primero inglés y luego castellano
  (preferencia del dueño). El límite son 3.000 caracteres para los dos textos juntos.
- Pedir a conocidos que comenten sirve en LinkedIn, **no** en Hacker News.

## 4. Material visual

1. Capturas reales: panel con problemas, lista de problemas con vista guiada y técnica,
   diagrama de flujo de una conversación. Siempre con la captura de ejemplo, nunca con
   datos reales de nadie.
2. Vídeo de 20 s (`difusion/demo-pcapanalyzer-20s.mp4` y `.gif` en la carpeta del
   proyecto). MP4 para LinkedIn y X; GIF para Reddit y la landing.
3. El diagnóstico de la demo es texto sin IA: no presentarlo como IA real.

## 5. Artículo técnico (opcional)

*«Cómo reconocer un firewall que bloquea en un pcap: el patrón SYN→RST en 5 ms»*, con el
ejemplo de la captura de muestra. Enseña a verlo a mano en Wireshark
(`tcp.flags.syn==1`, `tcp.flags.reset==1`) y, al final, una mención discreta a la
herramienta y al repo. Para posicionarse, no para vender.

## 6. Qué se mide

El producto es gratis, así que no hay ventas que contar. Lo que importa:

- Descargas del release en GitHub y estrellas del repo.
- Issues abiertos por gente de fuera, y sobre todo capturas reales que fallen.
- Visitas a la ficha de Gumroad y de dónde vienen.
- Comentarios en LinkedIn y en el hilo de r/msp que pidan detectores concretos.

Regla práctica (no es un dato): si un canal trae visitas pero ningún issue ni comentario
técnico, el mensaje no conecta con ese público; cambiar el gancho antes de insistir.

## 7. Antes de publicar en cualquier canal

- [ ] El enlace es el correcto (GitHub Release o demo) y abre bien en el móvil.
- [ ] Leídas las reglas del canal ese día.
- [ ] El texto dice bien qué ve la IA (§3) y no menciona precios ni compras.
- [ ] Hay 2–3 horas libres para contestar sin retrasos.
