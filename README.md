# Octopus

<img src="assets/octopus.png" alt="Ícono de Octopus" width="96" height="96">

Octopus administra las redes sociales de varios proyectos desde una API REST y un servidor MCP. Cada proyecto tiene una clave propia y solo puede ver y usar sus cuentas, archivos y publicaciones. La conexión usa el OAuth oficial de cada red. Los tokens se almacenan cifrados en el servidor.

| Red | Cuenta | Formatos implementados |
| --- | --- | --- |
| X | Cuenta de X autorizada | Posts de texto, JPG/PNG o MP4 |
| Facebook | Página con permiso para crear contenido | Posts de texto, JPG/PNG o MP4 e historias de foto o video |
| Instagram | Cuenta profesional Business o Creator | Posts con JPG y Reels con MP4. Las historias con JPG o MP4 requieren cuenta Business |
| LinkedIn | Página de empresa autorizada por un administrador | Posts de texto, JPG/PNG o MP4 |

Cada envío lleva como máximo un archivo. En las historias, el texto debe estar en la imagen o el video. Para usar la misma foto en Instagram y Facebook, subí un JPEG vertical de hasta 8 MB. Para video, usá MP4 vertical de 3 a 60 segundos. El valor de `scheduled_at` lleva zona horaria explícita, por ejemplo `2027-02-03T10:30:00-03:00`. [Historias de Facebook](https://developers.facebook.com/documentation/video-api/page-stories-api) · [Formatos de Instagram](https://developers.facebook.com/documentation/instagram-platform/instagram-graph-api/reference/ig-user/media)

## Arrancar en local

Se requiere Python 3.12 o posterior y [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked
cp .env.example .env
uv run python -c 'import secrets; print("OCTOPUS_ADMIN_KEY=" + secrets.token_urlsafe(32)); print("OCTOPUS_SECRET_KEY=" + secrets.token_hex(32))'
```

Guardá los dos valores en `.env` y conservá `OCTOPUS_SECRET_KEY` junto con la copia de seguridad de los datos, ya que se necesita para leer los tokens y comprobar las claves de proyecto. Iniciá el servidor y abrí la documentación interactiva en `http://localhost:8000/docs`.

```bash
uv run --locked --env-file .env uvicorn octopus.app:create_app --factory --host 127.0.0.1 --port 8000 --no-access-log
```

Creá un proyecto con `POST /v1/projects`. En este ejemplo `OCTOPUS_ADMIN_KEY` contiene la clave de administración. La respuesta incluye una `api_key`. Guardala y usala para ese proyecto en la API y el MCP. `POST /v1/projects/{id}/rotate-key` genera otra clave e invalida la anterior.

```bash
curl -fsS http://localhost:8000/v1/projects \
  -H "Authorization: Bearer $OCTOPUS_ADMIN_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Mi proyecto"}'
```

## Registrar las apps de las redes

Para probar con cuentas reales, usá un origen HTTPS accesible públicamente como `OCTOPUS_PUBLIC_URL`. Registrá en cada portal la URL de retorno completa que corresponde a su red. Facebook e Instagram también necesitan alcanzar ese origen para leer los archivos por un enlace firmado temporal. La documentación, la API y el MCP pueden probarse en local sin credenciales de las redes.

| Red | URL de retorno | Configuración de desarrollador |
| --- | --- | --- |
| X | `https://TU-DOMINIO/oauth/x/callback` | App confidencial de tipo Web App con OAuth 2.0, escritura y créditos de API. [Acceso](https://docs.x.com/x-api/getting-started/getting-access), [OAuth](https://docs.x.com/fundamentals/authentication/oauth-2-0/authorization-code), [precios por uso](https://docs.x.com/x-api/getting-started/pricing) |
| Facebook | `https://TU-DOMINIO/oauth/facebook/callback` | Facebook Login y acceso a Páginas. El administrador concede `pages_show_list`, `pages_read_engagement` y `pages_manage_posts`. Si usás Facebook Login for Business, `FACEBOOK_CONFIG_ID` debe apuntar a una configuración con User Access Token y esos permisos. [Pages API](https://developers.facebook.com/documentation/pages-api/posts), [Stories API](https://developers.facebook.com/documentation/video-api/page-stories-api) |
| Instagram | `https://TU-DOMINIO/oauth/instagram/callback` | Admite Unified Login e Instagram Login. [Unified Login](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login/get-started), [Instagram Login](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-instagram-login/get-started), [publicación](https://developers.facebook.com/documentation/instagram-platform/content-publishing) |
| LinkedIn | `https://TU-DOMINIO/oauth/linkedin/callback` | App aprobada para Community Management API con `rw_organization_admin` y `w_organization_social`. Conectá cada página con un administrador. [Acceso](https://learn.microsoft.com/en-us/linkedin/marketing/community-management/community-management-overview), [Posts API](https://learn.microsoft.com/en-us/linkedin/marketing/community-management/shares/posts-api) |

Para el piloto interno de Meta, agregá las personas y cuentas de prueba que correspondan en el panel de la app. Usar cuentas fuera de los roles de prueba puede requerir verificación, revisión y acceso avanzado. LinkedIn tiene niveles Development y Standard y publica los requisitos de cada uno. [Acceso de Meta](https://developers.facebook.com/documentation/development/release/access-verification), [niveles de LinkedIn](https://learn.microsoft.com/en-us/linkedin/marketing/community-management/community-management-overview)

Para usar Unified Login, guardá la URL HTTPS de retorno en el panel de Meta y asigná el ID de una configuración compatible con Instagram Login a `INSTAGRAM_CONFIG_ID`. Esa configuración debe incluir `instagram_basic` e `instagram_content_publish` y emitir un System-user access token. Usá el ID y secreto de la app de Meta en `INSTAGRAM_CLIENT_ID` e `INSTAGRAM_CLIENT_SECRET`. Las conexiones de Unified Login con vencimiento requieren volver a autorizarse cuando vence el token. [Configuración](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login/get-started), [tokens](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login/authentication)

Para habilitar historias con Unified Login, verificá que la cuenta sea Business en Instagram, agregá su `external_id` a `INSTAGRAM_UNIFIED_BUSINESS_ACCOUNT_IDS` y reiniciá Octopus. Las conexiones existentes quedan habilitadas con el mismo token. La variable admite IDs separados por comas. El perfil que devuelve Unified Login identifica la cuenta profesional por ID y nombre de usuario. [Descubrimiento de cuentas](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-unified-login/get-started#instagram-account-ids)

Con `INSTAGRAM_CONFIG_ID` vacío, las nuevas conexiones usan Instagram Login directo. Usá el ID y secreto de Instagram del panel de Meta y concedé `instagram_business_basic` e `instagram_business_content_publish`. [Configuración](https://developers.facebook.com/documentation/instagram-platform/instagram-api-with-instagram-login/get-started)

## Conectar Dot por MCP

### ChatGPT Work

1. En el servidor, configurá `OCTOPUS_PUBLIC_URL` con el origen HTTPS público y `OCTOPUS_MCP_OAUTH_PROJECT_ID` con el `id` de 32 caracteres hexadecimales del proyecto que querés conectar. Usá el `id` devuelto por `POST /v1/projects` o `GET /v1/projects`. Reiniciá Octopus con esa configuración.
2. En ChatGPT, abrí **Plugins**, seleccioná **+** y elegí **Add custom MCP server**. Ingresá `https://TU-DOMINIO/mcp`, elegí **OAuth** y usá el registro dinámico de clientes (DCR). Creá e instalá el plugin. [Guía de OpenAI](https://developers.openai.com/api/docs/guides/custom-mcp-server)
3. En un chat de Work, elegí el plugin con `@` y pedile que ejecute `list_capabilities` o `list_accounts`. Cuando ChatGPT te pida autorizar la conexión, ingresá la clave de ese proyecto en el formulario de Octopus, en el origen HTTPS que configuraste. [Probar un plugin en ChatGPT Work](https://developers.openai.com/plugins/quickstart)

Los tokens de este flujo dan acceso a las herramientas MCP del proyecto configurado. Rotar la clave del proyecto invalida sus autorizaciones de MCP y requiere volver a autorizar el plugin. Dejá `OCTOPUS_MCP_OAUTH_PROJECT_ID` vacío para deshabilitar este flujo.

### Otros clientes MCP

En un cliente que admita **Streamable HTTP** y encabezados personalizados, la URL es `https://TU-DOMINIO/mcp` y el encabezado es `Authorization: Bearer CLAVE_DEL_PROYECTO`. Para un cliente local que admita **stdio**, usá `uv` como comando y estos argumentos, con `OCTOPUS_API_KEY` configurada en el entorno seguro del cliente.

```text
--directory /ruta/absoluta/a/octopus run --locked octopus-mcp
```

El proceso stdio usa `http://127.0.0.1:8000` por defecto. Podés cambiar el origen con `OCTOPUS_API_URL`. [Transportes MCP](https://py.sdk.modelcontextprotocol.io/v1/)

### Usar las herramientas

1. `start_oauth` devuelve el enlace de conexión. Abrilo en el navegador y otorgá los permisos.
2. `get_oauth` devuelve las cuentas autorizadas. Usá `select_oauth_accounts` para elegir de forma explícita cuáles quedan vinculadas al proyecto.
3. `list_accounts` devuelve los identificadores internos y los formatos disponibles para cada cuenta. `list_capabilities` muestra qué admite cada red.
4. Si Dot puede proporcionar un archivo como base64, `upload_media` acepta JPG, PNG y MP4 de hasta 5 MiB. Usá la API REST para archivos más grandes. `prepare_publication` guarda el borrador con texto y archivo por destino. Revisá el contenido, las cuentas y el horario antes de que Dot llame a `confirm_publication`.
5. `get_publication` y `list_publications` muestran el resultado por cuenta. La llamada de confirmación pone el borrador en cola. El cliente MCP puede exigir aprobación del usuario para ejecutar esa herramienta.

## Publicar por REST

Usá `Authorization: Bearer CLAVE_DEL_PROYECTO` en las rutas del proyecto. Para vincular una red, llamá a `POST /v1/oauth/{red}`, abrí `authorization_url`, consultá `GET /v1/oauth/{id}` y enviá los `external_id` seleccionados a `POST /v1/oauth/{id}/select` como `{"account_ids":["..."]}`. `GET /v1/accounts` devuelve el `id` interno de cada cuenta vinculada.

Subí un archivo de hasta 32 MiB al endpoint de archivos y usá su `id` como `media_id`. Para publicar solo texto, omití la subida y el `media_id`.

```bash
curl -fsS http://localhost:8000/v1/media \
  -H "Authorization: Bearer $OCTOPUS_API_KEY" \
  -H 'Content-Type: image/jpeg' --data-binary @foto.jpg
```

Creá el borrador con `POST /v1/publications` y un encabezado `Idempotency-Key` único para ese borrador. Reutilizá la misma clave si tenés que reenviar el mismo pedido. Este cuerpo prepara una historia y un post de texto.

```json
{
  "targets": [
    {"account_id": "ID_DE_INSTAGRAM", "format": "story", "media_id": "ID_DEL_ARCHIVO"},
    {"account_id": "ID_DE_LINKEDIN", "format": "post", "text": "Actualización del proyecto"}
  ]
}
```

`POST /v1/publications/{id}/confirm` programa el envío o lo pone en cola para publicar de inmediato. `DELETE /v1/publications/{id}` cancela los envíos que aún estén en borrador o en cola. `DELETE /v1/accounts/{id}` limpia el token guardado y cancela los envíos pendientes de esa cuenta. Para retirar el permiso concedido a la app en la plataforma, revocalo también en la configuración de la red.

## Operación del piloto

Para instalarlo como servicio en Debian, usá la unidad [deploy/octopus.service](deploy/octopus.service). Espera una instalación en `/opt/octopus`, un entorno virtual `.venv`, un usuario de sistema `octopus` y la configuración en `/etc/octopus/octopus.env`. systemd crea `/var/lib/octopus` para los datos. Por defecto escucha en `127.0.0.1:8000`. `OCTOPUS_BIND_HOST` permite elegir la interfaz cuando el proxy está en otro equipo.

Ejecutá una sola instancia que permanezca activa, con un volumen persistente para `OCTOPUS_DATA_DIR` y HTTPS delante de Uvicorn. Si usás un proxy inverso, preservá el host público y omití los parámetros de consulta de `/oauth/` y `/media/` en sus logs. Para OAuth en MCP, el proxy debe enviar `X-Forwarded-Proto: https`. Si el proxy está en otro equipo, agregá su IP a `FORWARDED_ALLOW_IPS` en el entorno de Uvicorn. El límite del servidor es de 7 MiB por petición a `/mcp` y de 32 MiB por archivo en REST. Configurá el proxy para aceptar las cargas que vayas a usar. SQLite guarda la cola y los archivos permanecen en el volumen. Si el proceso se interrumpe durante un envío, el estado `unknown` indica que conviene comprobar la red antes de crear otro borrador. Los resultados confirmados registran el ID externo y el enlace cuando la red lo proporciona.

La carga verifica el tipo básico del archivo. La red verifica sus propios límites de peso, resolución, duración y códec. Para usar X con varias cuentas, prepará contenido diferenciado para cada una. [Reglas de automatización de X](https://help.x.com/en/rules-and-policies/x-automation)

```bash
uv run --locked pytest -q
```

Las pruebas simulan las respuestas de las APIs sociales. La validación con cuentas reales requiere credenciales, permisos y publicaciones de prueba autorizadas.
