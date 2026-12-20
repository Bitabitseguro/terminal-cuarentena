# Cómo contribuir

## Agregar o corregir una regla (no hace falta saber Python)

Todas las detecciones están en [`reglas.json`](reglas.json). Cada regla tiene esta forma:

```json
{
  "id": "certutil",
  "severidad": "ALTA",
  "categoria": "Descarga",
  "regex": "certutil(\\.exe)?\\s.*-(urlcache|decode|decodehex)\\b",
  "es": { "tecnico": "certutil usado para descargar o decodificar", "simple": "Usa la herramienta de certificados de Windows para bajar o desempaquetar archivos." },
  "en": { "tecnico": "certutil abused to download or decode files", "simple": "Abuses the Windows certificate tool to download or unpack files." }
}
```

- **id**: único, en minúsculas y con guiones.
- **severidad**: `CRITICA`, `ALTA`, `MEDIA` o `BAJA`. Una CRITICA o tres ALTA dan el veredicto "Malicioso".
- **categoria**: una de las claves de `categorias` (cada categoría trae el texto de "Qué hacer").
- **regex**: expresión regular de Python, sin distinguir mayúsculas. En JSON, cada `\` se escribe `\\`.
- **simple**: una frase que entienda alguien que **no sabe nada de computadores**. Sin siglas.
- Los textos en español (`es`) y en inglés (`en`) son obligatorios.

`instaladores_conocidos` lista URLs de instaladores legítimos. Solo agrega un aviso informativo: nunca cambia el veredicto.

## Antes de abrir el pull request

```
python -m unittest -v
```

Agrega una prueba en `test_analizador.py` con una muestra **inofensiva escrita a mano**. Si contiene palabras que un antivirus podría marcar, ármalas por partes (`"Add-Mp" + "Preference"`).

## Calibrar con muestras reales

`calibrar.py` mide aciertos y errores contra una carpeta con dos subcarpetas:

```
muestras/malicioso/   scripts maliciosos reales
muestras/limpio/      scripts legítimos
```

```
python calibrar.py muestras/ --detalle
```

Hazlo **dentro de Windows Sandbox** ([`sandbox/terminal-cuarentena.wsb`](sandbox/terminal-cuarentena.wsb)). En el pull request comparte solo el resultado y los SHA-256.

### Calibración automática con MalwareBazaar (recomendada)

[`sandbox/calibrar_real.py`](sandbox/calibrar_real.py) baja scripts maliciosos reales de MalwareBazaar (ClickFix, FakeCaptcha, `.ps1`, `.hta`, `.vbs`, AMOS) e instaladores oficiales legítimos, y los analiza **solo en memoria**: las muestras nunca tocan el disco. Se niega a correr fuera de Windows Sandbox.

1. Crea una clave gratuita en https://auth.abuse.ch/.
2. Crea una carpeta para resultados (por ejemplo `calibracion/` dentro del repo, que está en `.gitignore`) y guarda la clave en `clave_abuse_ch.txt` dentro de ella.
3. Edita las tres rutas de [`sandbox/calibracion.wsb`](sandbox/calibracion.wsb) y ábrelo con doble clic.
4. Al terminar, en tu carpeta quedan `resultado.md` y `resultado.json`: solo hashes, veredictos y reglas. Cierra el Sandbox y todo lo demás se borra.

Para ajustar reglas, mira las filas ❌: un malicioso que no se detectó es una regla que falta; un instalador limpio marcado como sospechoso es una regla demasiado amplia.

## Reglas del repositorio

- **Nunca subas malware real**: ni en commits, ni en issues, ni en pull requests. Usa hashes o enlaces de MalwareBazaar o VirusTotal.
- Escribe las URLs maliciosas desactivadas: `hxxps://sitio[.]com`.
- `analizador.py` no debe usar la red ni ejecutar el contenido: solo regex y decodificadores.
- En el sitio, el texto de las muestras se muestra siempre con `textContent`, nunca con `innerHTML`.
