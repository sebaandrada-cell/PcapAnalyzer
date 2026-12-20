# Montar tu propia instancia multiusuario

> **La beta pública se retiró el 28/11/2026.** La web pública (la demo enlazada
> en el README) solo muestra la demo, sin cuentas ni backend. PcapAnalyzer se usa instalado en tu equipo ([QUICKSTART.md](QUICKSTART.md)).
> Esta guía queda para quien quiera montar su propia instancia con cuentas de
> usuario.

Esta guía publica el frontend en Vercel (`*.vercel.app`), usa Supabase para
cuentas/datos/almacenamiento y Render para la API. El backend incluye el worker
de análisis en el mismo servicio de Render para evitar un segundo servicio de
pago durante la beta.

**Es una beta, no un despliegue comercial fiable.** El servicio gratuito de
Render puede suspenderse cuando queda inactivo y tardar en volver a responder.
Los límites de recursos y de almacenamiento de los planes gratuitos también
pueden cambiar. Antes de cobrar a clientes, usa servicios de producción,
configura límites de uso y facturación, y prueba recuperación, privacidad y
copias de seguridad. Este repositorio no integra pagos ni planes comerciales.

## 1. Preparar el código en GitHub

Usa tu propio fork o repositorio de GitHub (el oficial es público:
https://github.com/sebaandrada-cell/PcapAnalyzer). No incluyas archivos `.env`,
claves, contraseñas ni tokens. Render y Vercel leerán el repositorio para
desplegar cada parte.

## 2. Crear un proyecto Supabase independiente

Aunque ya uses Supabase para otros proyectos, crea un proyecto separado para
PcapAnalyzer. No reutilices sus datos ni pegues claves de otros proyectos.

1. En el proyecto nuevo, abre **SQL Editor** y ejecuta, en este orden, el
   contenido de las dos migraciones de `supabase/migrations/`:
   `20261021000000_shared_saas_infrastructure.sql` y
   `20261029000000_rls_policies_and_grants.sql`. La segunda añade las políticas
   RLS y los permisos; sin ella el esquema queda sin proteger. Con la CLI de
   Supabase basta `supabase db push`.
2. En **Project Settings → API**, guarda la Project URL, la clave `anon`/
   publishable y la clave `service_role`/secret.
3. En **Project Settings → Database**, copia la URI de conexión PostgreSQL y
   añade `?sslmode=require` (o `&sslmode=require` si la URI ya incluye
   parámetros).
4. En **Authentication → Providers**, habilita Email. Para pruebas cerradas
   puedes deshabilitar temporalmente la confirmación de email; antes de abrir
   el registro, configura SMTP propio y vuelve a exigir confirmación.

La clave `service_role` y la URI de base de datos son secretos del servidor:
guárdalas solo en Render. La clave `anon` se usa en el frontend y no sustituye
la autenticación de cada usuario.

## 3. Desplegar API y worker en Render

1. En Render, crea un **Web Service** de tipo Docker con `backend/Dockerfile`,
   contexto `backend`, comando `python -m app.render_service` y health check
   `/health`.
2. Añade estas variables. `AUTH_MODE=supabase` y
   `SUPABASE_STORAGE_BUCKET=pcap-captures`; el resto se rellena a mano desde el
   proyecto Supabase (las claves y la URI son secretos):
   - `SUPABASE_URL`
   - `SUPABASE_ANON_KEY`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `SUPABASE_DB_URL`
   - `CORS_ORIGINS`: por ahora se puede poner `http://localhost:5173`; más
     adelante añade aquí el dominio `https://<tu-app>.vercel.app`.
   - `TRUSTED_PROXY_HOPS=2` (Cloudflare + Render). Sin él, el límite por IP no
     ve la IP real del cliente.
   - `TRUSTED_PROXIES`: direcciones o redes (CIDR) de las que se acepta
     `X-Forwarded-For`. Por defecto, loopback y redes privadas (el nginx
     incluido llega desde la red de Docker). En Render, comprueba en el log que
     su proxy llega desde una red privada; si no, pon su red o `*`. Si las peticiones llegan desde otra dirección, el
     backend usa esa dirección y no hace caso de la cabecera: así nadie elige
     su IP enviando un `X-Forwarded-For` inventado. `*` confía en cualquiera.
   - Topes de abuso y de gasto: `IP_MAX_REQUESTS_PER_MINUTE=120`,
     `IP_MAX_UPLOADS_PER_MINUTE=6`, `LLM_MAX_EUR_PER_DAY` (10 €) y
     `LLM_MAX_EUR_PER_DAY_GLOBAL` (100 €). Deja `LLM_DEMO=1` hasta poner
     `ANTHROPIC_API_KEY`, y `MAX_UPLOAD_MB` igual o menor que el límite del
     bucket.
3. Despliega el servicio. La URL será similar a
   `https://<tu-servicio>.onrender.com`. Comprueba que
   `https://<url-api>/health` devuelve `"status": "ok"` y que `"auth"` informa
   `"mode": "supabase"`.

La configuración conjunta inicia FastAPI y el worker de la cola en el mismo
contenedor. Si uno de los dos procesos falla, el servicio se reinicia y Render
lo vuelve a desplegar.

## 4. Publicar el frontend en Vercel

1. En Vercel, importa el mismo repositorio.
2. En la configuración del proyecto, establece **Root Directory** en `frontend`.
   Usa el comando de build `npm run build` y la carpeta de salida `dist`.
3. Añade estas variables de entorno para **Production** (y Preview si quieres):
   - `VITE_SUPABASE_URL`: la Project URL de Supabase.
   - `VITE_SUPABASE_ANON_KEY`: la clave `anon`/publishable de Supabase.
   - `VITE_API_URL`: la URL de Render, por ejemplo
     `https://<tu-servicio>.onrender.com` (sin `/` final).
   - `VITE_DEMO_ONLY=0`: en Vercel la web se construye por defecto solo con la
     demo (como la web pública); con `0` muestra el inicio de sesión y usa la API.
4. Despliega y copia la URL gratuita `https://<tu-app>.vercel.app`.
5. Vuelve a Render y añade esa URL a `CORS_ORIGINS`. Si conservas el acceso de
   desarrollo local, sepárala con una coma:
   `http://localhost:5173,https://<tu-app>.vercel.app`
6. En Supabase, abre **Authentication → URL Configuration** y establece la URL
   de Vercel como **Site URL** y como URL de redirección permitida.
7. Entra en la URL de Vercel, crea una cuenta de prueba, inicia sesión y prueba
   una captura pequeña. Verifica además `/health` en la API.

Si cambias `VITE_API_URL` o las URLs permitidas de Supabase, vuelve a desplegar
el frontend para que la configuración quede incluida en el bundle.

## 5. Formulario de contacto (Vercel)

La web no publica ningún correo: el contacto va por el formulario `#contacto`, que usa la
función `frontend/api/contacto.js`. El correo de destino vive solo en variables de Vercel.

1. En [Cloudflare Turnstile](https://dash.cloudflare.com/?to=/:account/turnstile) crea un widget
   (o añade el dominio de Vercel a uno existente). Copia la **site key** (pública) y la **secret key**.
2. En Resend crea una clave de API. Con el remitente de pruebas solo se entrega al correo de la
   cuenta de Resend; para otro destino, verifica un dominio.
3. En Vercel → Settings → Environment Variables (proyecto `pcap-analyzer`, Production):
   - `VITE_TURNSTILE_SITE_KEY`: la site key (pública).
   - `TURNSTILE_SECRET`: la secret key.
   - `RESEND_API_KEY`: la clave de Resend.
   - `CONTACT_TO`: el correo que recibe los mensajes.
   - `CONTACT_FROM` (opcional) y `CONTACT_ORIGINS` (opcional, orígenes extra separados por comas).
4. Vuelve a desplegar. Sin estas variables el formulario responde «no disponible» y no envía nada.

## 6. Inicio de sesión con Google (opcional)

El botón «Continuar con Google» solo aparece con `VITE_GOOGLE_LOGIN=1`. Actívalo **después** de
configurar el proveedor, o el botón daría error.

1. En [Google Cloud](https://console.cloud.google.com/) crea un cliente OAuth «Aplicación web».
   - Orígenes de JavaScript autorizados: la URL de tu web (p. ej. `https://tu-dominio.example`).
   - URI de redirección autorizado: `https://<ref-del-proyecto>.supabase.co/auth/v1/callback`.
2. En Supabase → Authentication → Sign In / Providers → Google: activa, pega el Client ID y el
   Client Secret y guarda. En Authentication → URL Configuration, pon la URL de la web como
   Site URL y añade `https://<tu-dominio>/**` a Redirect URLs.
3. En Vercel (Production) añade `VITE_GOOGLE_LOGIN=1` y vuelve a desplegar.

## Límites de este despliegue

- Vercel proporciona un subdominio gratuito; no hace falta comprar un dominio
  para probar. GitHub Pages no es adecuado para esta configuración porque la
  API FastAPI y el worker no pueden ejecutarse allí.
- El primer acceso después de un periodo sin actividad puede tardar porque el
  backend gratuito de Render se suspende.
- La aplicación ya separa usuarios por espacios de trabajo, pero aún no hay
  pagos, gestión de suscripciones, planes, cuotas distintas por plan ni soporte
  comercial. Los límites actuales son compartidos/configurados por el servicio.
- En modo Supabase no se crean sesiones: la investigación interactiva con IA
  solo está en el modo `token` (instalación propia).
- No anuncies un SLA ni uses capturas sensibles de clientes reales hasta revisar
  el plan de alojamiento, la retención y borrado, el SMTP, las políticas de
  privacidad y las obligaciones legales aplicables.
