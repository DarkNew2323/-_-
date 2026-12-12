# ЧЕРВЬ_ИЯ — Web privada

## Incluye
- Login/registro por invitación de un solo uso.
- Vinculación de navegador mediante cookie persistente (no es huella física infalible).
- Chat IA mediante API compatible con OpenAI en servidor.
- Membresías con los seis precios acordados.
- Solicitudes de pago LemonCash / USDT BEP20 y carga de comprobante.
- Bot Telegram para generar/revocar invitaciones y revisar pagos.
- Diseño responsive para móvil, tablet y escritorio.

## Importante antes de producción
Este proyecto es una base funcional inicial, no una auditoría de seguridad ni una garantía de funcionamiento sin pruebas. Configura HTTPS y un PostgreSQL administrado. Revisa las condiciones de pago y valida manualmente cada transferencia. El estado del pago solo se activa al aprobar desde Telegram.

## Despliegue en Render
1. Crea una base PostgreSQL en Render y copia su Internal Database URL en `DATABASE_URL`.
2. Sube el contenido de esta carpeta a un repositorio GitHub.
3. Crea un Web Service desde ese repositorio. Runtime Python.
4. Build: `pip install -r requirements.txt`
5. Start: `uvicorn main:app --host 0.0.0.0 --port $PORT`
6. Añade variables:
   - `DATABASE_URL`: URL PostgreSQL de Render
   - `SESSION_SECRET`: cadena aleatoria larga (32+ bytes)
   - `BOT_TOKEN`: token del bot Telegram
   - `ADMIN_ID`: tu Chat ID numérico
   - `EROS_API_KEY`: clave del proveedor IA
   - `EROS_BASE_URL`: `https://eros-ai.onrender.com`
   - `EROS_MODEL`: modelo si tu API lo exige
   - `LEMON_QR_URL`: `https://cdn.imagetourls.com/uploads/tyImg/nZvSAY4d.jpg`
   - `USDT_BEP20_WALLET`: dirección pública de recepción USDT BEP20
   - `USD_TO_PEN`: `3.47`
   - `SUPPORT_USERNAME`: `Russuport`
7. Despliega y revisa los logs.

## Comandos de Telegram
- `/generar 5` crea cinco claves de invitación.
- `/claves` lista las últimas claves.
- `/revocar CH-XXXX-XXXX` revoca una invitación disponible.
- `/usuarios` lista usuarios.
- `/liberar ID` restablece el vínculo de dispositivo.

## Limitaciones y tareas pendientes para producción
- El flujo de registro consume una invitación en el primer alta. Para iniciar sesión de un usuario ya registrado se requiere implementar una pantalla de login separada que use sus credenciales; este MVP usa la clave como credencial de registro y login. No se almacenan contraseñas independientes.
- La carga de comprobante se reenvía al administrador; se debe revisar que el mensaje de pago llegue y que el archivo se adjunte correctamente.
- No hay integración automática con LemonCash ni verificación on-chain USDT. El administrador debe verificar el pago fuera de la web y aprobarlo manualmente.
- El botón de aprobación Telegram activa el plan en la base de datos. Notificaciones directas al usuario requieren asociar una cuenta Telegram de usuario.
- Para un despliegue comercial, añade rate limiting, CSRF, política de privacidad, términos, protección contra fuerza bruta, backups y pruebas de recuperación de cuenta.
