#!/usr/bin/env python3
"""
safe_terminal.py - Terminal de cuarentena para analizar "download cradles"
(irm URL | iex, iwr, curl | bash, etc.) SIN ejecutar nada.

Que hace:
  * Acepta comandos con aspecto de PowerShell/bash, extrae la URL y la descarga
    como BYTES (nunca los interpreta ni los ejecuta).
  * Guarda todo en ./cuarentena/<sha256>/ con extension inerte (.quarantine).
  * Decodifica estaticamente capas comunes de ofuscacion (Base64, -EncodedCommand,
    [char] arrays, cadenas invertidas, Gzip/Deflate) solo con regex.
  * Extrae IOCs (URLs, dominios, IPs, rutas, claves de registro) y marca
    comportamientos sospechosos con severidad.
  * Genera informe.md + meta.json por muestra.

Que NO hace:
  * No ejecuta, no evalua, no llama a powershell/bash/cmd en ningun momento.
  * No es un sandbox dinamico: para ver el comportamiento real usa una VM
    desechable (Windows Sandbox / VirtualBox con snapshot, sin carpetas compartidas).

El analisis vive en analizador.py (compartido con el sitio web).
Solo libreria estandar. Python 3.10+.
"""

import cmd
import hashlib
import json
import os
import re
import shlex
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

from analizador import (acciones, analyze_bytes, defang, detect_type, extract_url_from_command,
                        guess_ua, render_markdown)

QUARANTINE = Path(os.environ.get("CUARENTENA_DIR") or Path(__file__).resolve().parent / "cuarentena")
MAX_BYTES = 25 * 1024 * 1024
TIMEOUT = 20

# User-Agents: muchos servidores maliciosos entregan el payload solo a PowerShell
# y una pagina inocente a navegadores.
USER_AGENTS = {
    "powershell": "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.19045; en-US) WindowsPowerShell/5.1.19041.5247",
    "pwsh": "Mozilla/5.0 (Windows NT 10.0; Microsoft Windows 10.0.19045; en-US) PowerShell/7.4.6",
    "curl": "curl/8.9.1",
    "browser": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
}


# --------------------------------------------------------------------------
# Descarga segura (solo bytes)
# --------------------------------------------------------------------------
class _RedirectLogger(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append({"codigo": code, "a": newurl})
        if len(self.chain) > 8:
            raise urllib.error.HTTPError(newurl, code, "Demasiadas redirecciones", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, ua_key: str = "powershell"):
    if not re.match(r"(?i)^https?://", url):
        raise ValueError("Solo se permiten URLs http/https")
    redir = _RedirectLogger()
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(redir, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENTS[ua_key], "Accept": "*/*"})
    status, headers = None, {}
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            status = r.status
            headers = dict(r.headers.items())
            data = r.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        status = e.code
        headers = dict(e.headers.items()) if e.headers else {}
        data = e.read(MAX_BYTES + 1) if e.fp else b""
    truncated = len(data) > MAX_BYTES
    return {
        "url": url,
        "url_final": redir.chain[-1]["a"] if redir.chain else url,
        "redirecciones": redir.chain,
        "status": status,
        "headers": headers,
        "user_agent": USER_AGENTS[ua_key],
        "truncado": truncated,
    }, data[:MAX_BYTES]


def save_sample(data: bytes, report: dict) -> Path:
    d = QUARANTINE / report["sha256"][:16]
    d.mkdir(parents=True, exist_ok=True)
    (d / "payload.quarantine").write_bytes(data)  # extension inerte
    text = report.pop("_texto", None)
    if text is not None:
        (d / "payload_texto.txt.quarantine").write_text(text, encoding="utf-8", errors="replace")
    for i, layer in enumerate(report.get("capas_decodificadas", []), 1):
        (d / f"capa_{i:02d}.txt.quarantine").write_text(layer["contenido"], encoding="utf-8", errors="replace")
    (d / "meta.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (d / "informe.md").write_text(render_markdown(report), encoding="utf-8")
    return d


# --------------------------------------------------------------------------
# Salida en consola
# --------------------------------------------------------------------------
COLORS = {"CRITICA": "\033[41;97m", "ALTA": "\033[91m", "MEDIA": "\033[93m", "BAJA": "\033[96m"}
RESET = "\033[0m"


def c(sev, s):
    return f"{COLORS.get(sev, '')}{s}{RESET}" if sys.stdout.isatty() else s


def print_summary(r: dict, folder: Path):
    print(f"\n  Tipo:      {r['tipo']}   ({r['tamano']} bytes, entropia {r['entropia']})")
    print(f"  SHA256:    {r['sha256']}")
    if r.get("status") is not None:
        print(f"  HTTP:      {r['status']}   final: {r.get('url_final')}")
    print(f"  Capas decodificadas: {len(r.get('capas_decodificadas', []))}")
    print("  Hallazgos:")
    if not r["hallazgos"]:
        print("    (ninguno)")
    for h in r["hallazgos"]:
        print(f"    {c(h['severidad'], '[' + h['severidad'] + ']'):<20} {h['categoria']}: {h['descripcion']}")
    urls = r["iocs"]["urls"]
    if urls:
        print("  URLs encontradas (posibles 2a etapa):")
        for i, u in enumerate(urls, 1):
            print(f"    {i}. {defang(u)}")
    if r.get("resumen"):
        print("\n  En palabras simples, este contenido:")
        for x in r["resumen"]:
            print(f"    - {x}")
    acc = acciones(r["hallazgos"])
    if acc:
        print("\n  Que hacer:")
        for n, a in acc:
            print(f"    * {n}: {a}")
    if r.get("instaladores_conocidos"):
        print(f"\n  Nota: la URL es de un instalador conocido ({', '.join(r['instaladores_conocidos'])}).")
        print("  Si la copiaste tu mismo desde su sitio oficial, probablemente es legitima.")
    print(f"\n  VEREDICTO: {r['veredicto']}")
    print(f"  Guardado en: {folder}\n")


# --------------------------------------------------------------------------
# La "terminal"
# --------------------------------------------------------------------------
class SafeTerminal(cmd.Cmd):
    intro = (
        "\n=== Terminal de cuarentena ===\n"
        "Pega comandos como:  irm sitio.com/install | iex\n"
        "Nada se ejecuta: el contenido se descarga como datos y se analiza.\n"
        "Escribe 'ayuda' para ver comandos.\n"
    )
    prompt = "PS cuarentena> "

    def __init__(self):
        super().__init__()
        self.last = None
        QUARANTINE.mkdir(exist_ok=True)

    # cualquier linea que no sea comando conocido se trata como cradle
    def default(self, line):
        url = extract_url_from_command(line)
        if not url:
            print("  No encontre una URL en ese comando. (Nada se ejecuto.)")
            return
        ua = guess_ua(line)
        print(f"  [simulado] '{line.strip()}'\n  -> descargando como DATOS: {url}  (UA: {ua})")
        self._fetch_and_analyze(url, ua)

    def _fetch_and_analyze(self, url, ua="powershell"):
        try:
            meta, data = fetch(url, ua)
        except Exception as e:
            print(f"  Error de descarga: {e}")
            return
        r = analyze_bytes(data, meta)
        folder = save_sample(data, r)
        self.last = r
        print_summary(r, folder)

    def do_fetch(self, arg):
        """fetch <url> [powershell|pwsh|curl|browser]  Descarga como datos con el UA indicado."""
        parts = shlex.split(arg)
        if not parts:
            print("  uso: fetch <url> [ua]")
            return
        ua = parts[1] if len(parts) > 1 and parts[1] in USER_AGENTS else "powershell"
        url = parts[0] if "://" in parts[0] else "https://" + parts[0]
        self._fetch_and_analyze(url, ua)

    def do_compare(self, arg):
        """compare <url>  Descarga con UA de PowerShell y de navegador y compara (cloaking)."""
        url = arg.strip()
        if not url:
            return
        if "://" not in url:
            url = "https://" + url
        res = {}
        for ua in ("powershell", "browser"):
            try:
                _, data = fetch(url, ua)
                res[ua] = hashlib.sha256(data).hexdigest()
                print(f"  {ua:<10} {len(data):>8} bytes  {res[ua][:16]}  {detect_type(data)}")
            except Exception as e:
                print(f"  {ua:<10} error: {e}")
        if len(set(res.values())) > 1:
            print("  ! El servidor entrega contenido DISTINTO segun el cliente (cloaking: muy sospechoso).")

    def do_page(self, arg):
        """page <url>  Descarga una pagina como navegador y busca el comando oculto (ClickFix)."""
        url = arg.strip()
        if url:
            self._fetch_and_analyze(url if "://" in url else "https://" + url, "browser")

    def do_follow(self, arg):
        """follow <n>  Descarga (como datos) la URL n del ultimo analisis: 2a etapa."""
        if not self.last:
            print("  No hay analisis previo.")
            return
        try:
            u = self.last["iocs"]["urls"][int(arg) - 1]
        except (ValueError, IndexError):
            print("  Numero invalido.")
            return
        u = u.replace("(sin esquema) ", "https://") if u.startswith("(sin esquema)") else u
        self._fetch_and_analyze(u)

    def do_analyze(self, arg):
        """analyze <archivo>  Analiza un archivo local (p.ej. un .ps1 que te enviaron)."""
        p = Path(arg.strip().strip('"'))
        if not p.is_file():
            print("  No existe ese archivo.")
            return
        data = p.read_bytes()
        r = analyze_bytes(data, {"origen_local": str(p)})
        folder = save_sample(data, r)
        self.last = r
        print_summary(r, folder)

    def do_paste(self, arg):
        """paste  Pega un script directamente; termina con una linea que diga FIN."""
        print("  Pega el contenido. Escribe FIN en una linea sola para terminar.")
        lines = []
        while True:
            try:
                l = input()
            except EOFError:
                break
            if l.strip() == "FIN":
                break
            lines.append(l)
        data = "\n".join(lines).encode("utf-8")
        r = analyze_bytes(data, {"origen": "pegado"})
        folder = save_sample(data, r)
        self.last = r
        print_summary(r, folder)

    def do_ls(self, arg):
        """ls  Lista muestras en cuarentena."""
        for d in sorted(QUARANTINE.iterdir()):
            m = d / "meta.json"
            if m.exists():
                j = json.loads(m.read_text(encoding="utf-8"))
                print(f"  {d.name}  {j.get('veredicto','?')[:40]:<40} {j.get('url') or j.get('origen_local') or j.get('origen','')}")

    def do_show(self, arg):
        """show <id>  Muestra el informe de una muestra."""
        f = QUARANTINE / arg.strip() / "informe.md"
        print(f.read_text(encoding="utf-8") if f.exists() else "  No existe.")

    def do_ayuda(self, arg):
        """ayuda  Lista de comandos."""
        self.do_help(arg)

    def do_exit(self, arg):
        """exit  Salir."""
        return True

    do_salir = do_exit
    do_quit = do_exit

    def emptyline(self):
        pass


def main():
    if hasattr(sys.stdout, "reconfigure"):  # consolas/pipes en cp1252 no deben romper con tildes o flechas
        sys.stdout.reconfigure(errors="replace")
    if len(sys.argv) > 1:
        # modo no interactivo:  python safe_terminal.py "irm x.com/install | iex"
        #                       python safe_terminal.py --file muestra.ps1
        t = SafeTerminal()
        if sys.argv[1] == "--file" and len(sys.argv) > 2:
            t.do_analyze(sys.argv[2])
        else:
            t.onecmd(" ".join(sys.argv[1:]))
        return
    try:
        SafeTerminal().cmdloop()
    except KeyboardInterrupt:
        print()


if __name__ == "__main__":
    main()
