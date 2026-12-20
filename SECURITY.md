# Seguridad

## Reportar un problema

Si encuentras una forma de que esta herramienta **ejecute** contenido analizado, o de inyectar código en el sitio web (XSS), no lo publiques como issue. Usa **Security → Report a vulnerability** en la pestaña del repositorio en GitHub.

## Muestras

No adjuntes malware real a issues ni a pull requests. Comparte el SHA-256 o un enlace de MalwareBazaar o VirusTotal.

## Garantías de diseño

- `analizador.py` no usa la red y nunca evalúa el contenido: solo usa expresiones regulares y decodificadores.
- `safe_terminal.py` nunca llama a PowerShell, cmd ni bash. Descarga bytes y los guarda con extensión `.quarantine`.
- El sitio pone el texto analizado con `textContent` (nunca `innerHTML`). Su política CSP prohíbe scripts inline y cualquier conexión a otros dominios: Pyodide se sirve desde el mismo sitio (`vendor/pyodide/`).
