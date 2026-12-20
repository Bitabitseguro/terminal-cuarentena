#!/usr/bin/env python3
"""
calibrar.py - Mide aciertos y errores de las reglas contra una carpeta de muestras.

Estructura esperada (el nombre de la subcarpeta es lo que DEBERIA salir):
    muestras/
      malicioso/   scripts maliciosos reales (p. ej. de MalwareBazaar)
      limpio/      scripts legitimos (instaladores de Chocolatey, Scoop, etc.)

Uso:   python calibrar.py muestras/
       python calibrar.py muestras/ --detalle     (muestra que reglas saltaron)

Solo LEE los archivos; nunca los ejecuta. Aun asi, con muestras reales hazlo dentro
de Windows Sandbox (ver sandbox/terminal-cuarentena.wsb): tu antivirus las borrara
si estan en tu equipo, y no deben subirse nunca al repositorio.
"""

import sys
from pathlib import Path

from analizador import analyze_bytes

# "malicioso" debe salir malicioso; "limpio" no debe salir malicioso ni sospechoso.
ACIERTO = {
    "malicioso": lambda nivel: nivel in ("malicioso", "binario"),
    "limpio": lambda nivel: nivel in ("limpio", "revisar"),
}


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    base = Path(sys.argv[1])
    detalle = "--detalle" in sys.argv
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    total = errores = 0
    for esperado, ok in ACIERTO.items():
        carpeta = base / esperado
        if not carpeta.is_dir():
            continue
        for f in sorted(p for p in carpeta.rglob("*") if p.is_file()):
            r = analyze_bytes(f.read_bytes(), {"origen_local": str(f)})
            bien = ok(r["nivel"])
            total += 1
            errores += not bien
            marca = "ok " if bien else "MAL"
            print(f"{marca} {esperado:<10} -> {r['nivel']:<10} {f.relative_to(base)}")
            if detalle or not bien:
                print("      reglas: " + (", ".join(h["id"] for h in r["hallazgos"]) or "(ninguna)"))
    if not total:
        print(f"No encontre {base}/malicioso ni {base}/limpio.")
        return 2
    print(f"\n{total - errores}/{total} correctas, {errores} errores.")
    return 1 if errores else 0


if __name__ == "__main__":
    sys.exit(main())
