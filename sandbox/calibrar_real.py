#!/usr/bin/env python3
"""
calibrar_real.py - Calibra las reglas con muestras REALES, pensado para Windows Sandbox.

  * malicioso: scripts de MalwareBazaar (abuse.ch) etiquetados ClickFix, ps1, hta...
  * limpio:    instaladores oficiales que se usan con "irm ... | iex" o "curl ... | bash".

Las muestras NUNCA se escriben a disco: se descargan, se descomprimen y se analizan en
memoria. En la carpeta de salida solo quedan hashes, veredictos y reglas (se puede compartir).

Necesita una clave gratuita de abuse.ch (https://auth.abuse.ch/), guardada en
<carpeta_salida>/clave_abuse_ch.txt. Sin clave, solo se miden los instaladores limpios.

Uso (dentro del Sandbox):  python calibrar_real.py C:\\calibracion [--limite 25]
"""

import io
import json
import os
import sys
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analizador import analyze_bytes  # noqa: E402
from calibrar import ACIERTO  # noqa: E402
from safe_terminal import fetch  # noqa: E402

MB_API = "https://mb-api.abuse.ch/api/v1/"
ZIP_PASSWORD = b"infected"  # convencion de MalwareBazaar
# Solo scripts: los binarios no los analiza bien un analizador de texto.
TIPOS_TEXTO = {"ps1", "bat", "cmd", "vbs", "js", "hta", "sh", "html", "htm", "txt", "wsf"}
CONSULTAS = [("get_taginfo", "tag", "ClickFix"), ("get_taginfo", "tag", "FakeCaptcha"),
             ("get_file_type", "file_type", "ps1"), ("get_file_type", "file_type", "hta"),
             ("get_file_type", "file_type", "vbs"), ("get_taginfo", "tag", "AMOS")]

LIMPIOS = [
    "https://community.chocolatey.org/install.ps1",
    "https://get.scoop.sh",
    "https://ohmyposh.dev/install.ps1",
    "https://astral.sh/uv/install.ps1",
    "https://astral.sh/uv/install.sh",
    "https://bun.sh/install.ps1",
    "https://deno.land/install.ps1",
    "https://get.pnpm.io/install.ps1",
    "https://dot.net/v1/dotnet-install.ps1",
    "https://sh.rustup.rs",
    "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh",
    "https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh",
    "https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh",
    "https://christitus.com/win",
]


def mb(clave: str, **form) -> bytes:
    req = urllib.request.Request(MB_API, data=urllib.parse.urlencode(form).encode(),
                                 headers={"Auth-Key": clave, "User-Agent": "terminal-cuarentena-calibracion"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def candidatos(entradas, ya_vistos, limite):
    """Filtra la respuesta de MalwareBazaar: solo scripts y sin repetir hashes."""
    out = []
    for e in entradas or []:
        h = e.get("sha256_hash")
        if h and h not in ya_vistos and (e.get("file_type") or "").lower() in TIPOS_TEXTO:
            ya_vistos.add(h)
            out.append(e)
            if len(out) >= limite:
                break
    return out


def descomprimir(zbytes: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(zbytes)) as z:
        return z.read(z.namelist()[0], pwd=ZIP_PASSWORD)


def medir(data: bytes, esperado: str, origen: str) -> dict:
    r = analyze_bytes(data, {"origen": origen})
    return {"esperado": esperado, "origen": origen, "sha256": r["sha256"], "nivel": r["nivel"],
            "ok": ACIERTO[esperado](r["nivel"]), "reglas": [h["id"] for h in r["hallazgos"]]}


def informe(filas) -> str:
    out = [f"# Calibración con muestras reales ({datetime.now(timezone.utc):%Y-%m-%d})", ""]
    for esperado in ACIERTO:
        fs = [f for f in filas if f["esperado"] == esperado]
        if fs:
            out.append(f"- **{esperado}**: {sum(f['ok'] for f in fs)}/{len(fs)} correctas")
    out += ["", "| ok | esperado | resultado | origen | sha256 | reglas |", "|---|---|---|---|---|---|"]
    for f in sorted(filas, key=lambda f: (f["ok"], f["esperado"])):
        origen = f["origen"].replace("https://", "hxxps://").replace("|", "/")
        out.append(f"| {'✅' if f['ok'] else '❌'} | {f['esperado']} | {f['nivel']} | {origen} | `{f['sha256'][:16]}` | {', '.join(f['reglas']) or '-'} |")
    out += ["", "Solo hashes y resultados: las muestras nunca se guardaron en disco."]
    return "\n".join(out) + "\n"


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    salida = Path(args[0])
    limite = int(args[args.index("--limite") + 1]) if "--limite" in args else 25
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if os.environ.get("USERNAME") != "WDAGUtilityAccount" and "--fuera-del-sandbox" not in args:
        print("Esto descarga malware real. Ejecútalo dentro de Windows Sandbox (sandbox/calibracion.wsb).")
        return 2
    filas = []

    for url in LIMPIOS:
        try:
            _, data = fetch(url, "powershell")
            filas.append(medir(data, "limpio", url))
            print(f"limpio     {filas[-1]['nivel']:<10} {url}")
        except Exception as e:
            print(f"limpio     ERROR      {url}: {e}")

    clave_f = salida / "clave_abuse_ch.txt"
    clave = clave_f.read_text(encoding="utf-8").strip() if clave_f.exists() else ""
    if not clave:
        print(f"\nSin clave en {clave_f}: me salto las muestras maliciosas.")
    vistos = set()
    for query, campo, valor in CONSULTAS if clave else []:
        try:
            resp = json.loads(mb(clave, query=query, **{campo: valor}, limit=1000))
        except Exception as e:
            print(f"MalwareBazaar {valor}: {e}")
            continue
        if resp.get("query_status") != "ok":
            print(f"MalwareBazaar {valor}: {resp.get('query_status')}")
            continue
        for e in candidatos(resp.get("data"), vistos, limite):
            try:
                data = descomprimir(mb(clave, query="get_file", sha256_hash=e["sha256_hash"]))
                origen = f"MalwareBazaar {valor} ({e.get('signature') or e.get('file_type')})"
                filas.append(medir(data, "malicioso", origen))
                print(f"malicioso  {filas[-1]['nivel']:<10} {e['sha256_hash'][:16]} {origen}")
            except Exception as ex:
                print(f"malicioso  ERROR      {e['sha256_hash'][:16]}: {ex}")

    salida.mkdir(parents=True, exist_ok=True)
    (salida / "resultado.md").write_text(informe(filas), encoding="utf-8")
    (salida / "resultado.json").write_text(json.dumps(filas, indent=1), encoding="utf-8")
    print(f"\nListo: {salida / 'resultado.md'}  (comparte este archivo, no las muestras)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
