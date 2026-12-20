"""
analizador.py - Nucleo de analisis ESTATICO de scripts (sin red, sin ejecutar nada).

Lo usan la terminal (safe_terminal.py) y el sitio web (index.html, via Pyodide).
Solo libreria estandar. Nunca evalua ni ejecuta el contenido analizado.
"""

import base64
import gzip
import hashlib
import ipaddress
import math
import re
import urllib.parse
import zlib
from datetime import datetime, timezone

MAX_DECODE_DEPTH = 6

# --------------------------------------------------------------------------
# Reglas de deteccion: (severidad, categoria, descripcion, regex)
# --------------------------------------------------------------------------
RULES = [
    # Ejecucion dinamica
    ("ALTA", "Ejecucion", "Invoke-Expression / iex (ejecuta texto como codigo)", r"\b(invoke-expression|iex)\b"),
    ("ALTA", "Ejecucion", "ScriptBlock creado desde texto", r"\[scriptblock\]::create"),
    ("MEDIA", "Ejecucion", "Start-Process / ejecucion de binario", r"\b(start-process|saps)\b|\.start\(\)"),
    ("MEDIA", "Ejecucion", "Invoke via rundll32/regsvr32/mshta/wscript", r"\b(rundll32|regsvr32|mshta|wscript|cscript)(\.exe)?\b"),
    ("ALTA", "Ejecucion", "Carga de ensamblado .NET en memoria", r"\[(system\.)?reflection\.assembly\]::load|assembly\]::load\("),
    ("ALTA", "Ejecucion", "Inyeccion/memoria nativa (VirtualAlloc, CreateThread...)", r"\b(virtualalloc|virtualprotect|createthread|writeprocessmemory|createremotethread|ntallocatevirtualmemory)\b"),
    # Descarga
    ("MEDIA", "Descarga", "Descarga web (irm/iwr/WebClient/BITS/curl)", r"\b(invoke-restmethod|invoke-webrequest|irm|iwr|downloadstring|downloadfile|downloaddata|start-bitstransfer|bitsadmin|net\.webclient|curl(\.exe)?|wget)\b"),
    # Evasion de defensas
    ("CRITICA", "Evasion", "Excluye rutas/procesos de Windows Defender", r"add-mppreference\b.*-exclusion|-exclusion(path|process|extension)"),
    ("CRITICA", "Evasion", "Desactiva proteccion de Defender", r"set-mppreference\b.*-disable|disablerealtimemonitoring|disablebehaviormonitoring|disableioavprotection"),
    ("CRITICA", "Evasion", "Bypass de AMSI", r"amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext"),
    ("ALTA", "Evasion", "Ventana oculta / sin perfil / bypass de politica", r"-w(indowstyle)?\s+h(idden)?\b|-nop(rofile)?\b|-ep\s+bypass|executionpolicy\s+bypass|-noni\b"),
    ("ALTA", "Evasion", "Borrado de logs / historial", r"wevtutil\s+cl|clear-eventlog|remove-item.*consolehost_history"),
    ("MEDIA", "Evasion", "Comando codificado (-EncodedCommand)", r"\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}"),
    # Privilegios
    ("ALTA", "Privilegios", "Pide elevar a administrador (RunAs)", r"-verb\s+runas|\brunas\b"),
    ("ALTA", "Privilegios", "Bypass de UAC conocido (fodhelper/eventvwr/computerdefaults)", r"fodhelper|eventvwr|computerdefaults|ms-settings\\shell\\open\\command"),
    # Persistencia
    ("ALTA", "Persistencia", "Tarea programada", r"\bschtasks\b|register-scheduledtask|new-scheduledtask"),
    ("ALTA", "Persistencia", "Clave Run/RunOnce del registro", r"currentversion\\run(once)?\b"),
    ("ALTA", "Persistencia", "Carpeta Inicio (Startup)", r"start menu\\programs\\startup|shell:startup"),
    ("ALTA", "Persistencia", "Servicio nuevo / WMI event subscription", r"new-service|sc(\.exe)?\s+create|__eventfilter|commandlineeventconsumer"),
    # Robo de datos
    ("CRITICA", "Robo de datos", "Acceso a credenciales/cookies de navegador", r"login data|local state|cookies\.sqlite|\\user data\\default|logins\.json|key4\.db"),
    ("CRITICA", "Robo de datos", "Billeteras cripto / extensiones", r"\b(metamask|exodus|electrum|atomic wallet|phantom|trust wallet|wallet\.dat|nkbihfbeogaeaoehlefnkodbefgpgknn)\b"),
    ("ALTA", "Robo de datos", "Discord/Telegram tokens o sesiones", r"discord.*(token|leveldb)|tdata\b|telegram desktop"),
    ("ALTA", "Robo de datos", "Portapapeles (clipper)", r"get-clipboard|set-clipboard|clipboard\]::"),
    ("MEDIA", "Robo de datos", "Captura de pantalla", r"copyfromscreen|screenshot"),
    # Exfiltracion / C2
    ("ALTA", "Exfiltracion", "Webhook de Discord / bot de Telegram", r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot"),
    ("MEDIA", "Exfiltracion", "Subida de datos (POST/UploadString/UploadFile)", r"-method\s+post|uploadstring|uploadfile|uploaddata"),
    ("MEDIA", "Exfiltracion", "Pastebins / hosting anonimo", r"pastebin\.com|paste\.ee|transfer\.sh|anonfiles|gofile\.io|temp\.sh|ngrok"),
    # Ofuscacion
    ("MEDIA", "Ofuscacion", "Decodificacion Base64 en runtime", r"frombase64string"),
    ("MEDIA", "Ofuscacion", "Descompresion en runtime (Gzip/Deflate)", r"gzipstream|deflatestream|io\.compression"),
    ("BAJA", "Ofuscacion", "Construccion por [char] / -join / -bxor", r"\[char\]\s*\d+|-join|-bxor"),
    ("BAJA", "Ofuscacion", "Invertido de cadenas", r"\[array\]::reverse|-split\s*''\s*\|\s*\?|\[-1\.\.-"),
    # Sistema
    ("MEDIA", "Sistema", "Modifica politica de ejecucion o firewall", r"set-executionpolicy|netsh\s+advfirewall|new-netfirewallrule"),
    ("ALTA", "Sistema", "Borra copias de sombra / backups (tipico de ransomware)", r"vssadmin.*delete|wmic\s+shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no"),
    ("MEDIA", "Sistema", "Activador KMS/crack (falso activador frecuente)", r"\bkms\b|slmgr|ohook|hwid.*activ|activat(or|ion)"),
    # ClickFix: paginas que copian un comando al portapapeles y piden pegarlo
    ("ALTA", "ClickFix", "La pagina copia texto al portapapeles", r"navigator\.clipboard\.writetext|execcommand\(\s*['\"]copy"),
    ("ALTA", "ClickFix", "Instrucciones para pegar en Ejecutar/PowerShell (Win+R, Ctrl+V)", r"win(dows)?(\s*key)?\s*\+\s*r\b|ctrl\s*\+\s*v\b"),
    ("MEDIA", "ClickFix", "Falso CAPTCHA / verificacion humana", r"i'?m not a robot|no soy un robot|verify you are human|verifica que eres humano|verification id"),
]
COMPILED_RULES = [(s, c, d, re.compile(r, re.I | re.S)) for s, c, d, r in RULES]
SEV_ORDER = {"CRITICA": 0, "ALTA": 1, "MEDIA": 2, "BAJA": 3}

URL_RE = re.compile(r"""(?i)\b((?:https?|ftp)://[^\s'"`<>)\]}|;,]+)""")
BARE_HOST_RE = re.compile(r"""(?i)(?:irm|iwr|invoke-restmethod|invoke-webrequest|curl|wget)\s+(?:-uri\s+)?['"]?([a-z0-9.-]+\.[a-z]{2,}(?:/[^\s'"|;]*)?)""")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WINPATH_RE = re.compile(r"""(?i)(?:[a-z]:\\|%[a-z]+%\\|\$env:[a-z]+\\?)[^\s'"`|;<>]{2,}""")
REG_RE = re.compile(r"""(?i)\b(?:hk(?:lm|cu|cr|u)|hkey_[a-z_]+)(?::)?\\[^\s'"`|;]+""")
B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
ENC_CMD_RE = re.compile(r"(?i)\s-e(?:nc|ncodedcommand|c)?\s+([A-Za-z0-9+/=]{20,})")
CHAR_ARRAY_RE = re.compile(r"(?i)((?:\[char\]\s*\d{2,3}\s*\+?\s*){4,})")
NUM_ARRAY_RE = re.compile(r"(?:\b\d{2,3}\s*,\s*){8,}\d{2,3}\b")
BYTE_ARRAY_RE = re.compile(r"(?:\b\d{1,3}\s*,\s*){8,}\d{1,3}\b")
XOR_KEY_RE = re.compile(r"(?i)-bxor\s*\(?\s*(0x[0-9a-f]{1,2}|\d{1,3})\b")

# Ofuscacion "de texto" que PowerShell resuelve al parsear. La deshacemos con regex.
CONCAT_RE = re.compile(r"""(['"])([^'"\n]*)\1\s*\+\s*(['"])([^'"\n]*)\3""")
FORMAT_RE = re.compile(r"""(?i)\(?\s*(['"])([^'"\n]*\{\d+\}[^'"\n]*)\1\s*\)?\s*-f\s*((?:(['"])[^'"\n]*\4\s*,\s*)*(['"])[^'"\n]*\5)""")
# Variables con valor fijo en cualquier Windows, usadas para armar "iex" letra a letra.
KNOWN_VARS = {
    "env:comspec": "C:\\WINDOWS\\system32\\cmd.exe",
    "pshome": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
    "shellid": "Microsoft.PowerShell",
    "verbosepreference": "SilentlyContinue",
}
KNOWN_VAR_RE = re.compile(r"(?i)\$\{?(env:comspec|pshome|shellid|verbosepreference)\}?(?:\.tostring\(\))?\s*\[\s*([\d,\s]+)\]")
# ClickFix: texto que la pagina mete al portapapeles
CLIP_LITERAL_RE = re.compile(r"""(?is)writetext\(\s*(['"`])((?:\\.|(?!\1).)*)\1""")
CLIP_VAR_RE = re.compile(r"""(?i)writetext\(\s*([a-z_$][\w$]*)\s*\)""")
TEXTAREA_VALUE_RE = re.compile(r"""(?is)\.value\s*=\s*(['"`])((?:\\.|(?!\1).)*)\1""")


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def detect_type(data: bytes) -> str:
    sigs = [
        (b"MZ", "Ejecutable Windows (PE: .exe/.dll)"),
        (b"PK\x03\x04", "ZIP (o .docx/.jar/.msix)"),
        (b"\x1f\x8b", "GZIP"),
        (b"Rar!", "RAR"),
        (b"7z\xbc\xaf", "7-Zip"),
        (b"%PDF", "PDF"),
        (b"\x7fELF", "Ejecutable Linux (ELF)"),
        (b"\xd0\xcf\x11\xe0", "OLE (Office antiguo / .msi)"),
        (b"L\x00\x00\x00\x01\x14\x02\x00", "Acceso directo .lnk"),
    ]
    for magic, name in sigs:
        if data.startswith(magic):
            return name
    head = data[:2048].lower()
    if b"<html" in head or b"<!doctype html" in head:
        return "HTML"
    try:
        data[:4096].decode("utf-8")
        return "Texto (posible script)"
    except UnicodeDecodeError:
        pass
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "Texto UTF-16 (posible script)"
    return "Binario desconocido"


def to_text(data: bytes) -> str:
    if data[:2] == b"\xff\xfe":
        return data.decode("utf-16-le", "replace")
    if data[:2] == b"\xfe\xff":
        return data.decode("utf-16-be", "replace")
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    # Heuristica UTF-16LE sin BOM
    if len(data) > 8 and data[1:20:2].count(0) >= 8:
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
    return ok / len(s)


def try_b64(blob: str):
    """Devuelve texto decodificado si el blob es Base64 que produce algo legible."""
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
    except Exception:
        return None
    candidates = []
    for enc in ("utf-16-le", "utf-8"):
        try:
            candidates.append((raw.decode(enc), enc))
        except UnicodeDecodeError:
            continue
    # Gzip / Deflate dentro del base64
    for fn, name in ((gzip.decompress, "gzip"), (lambda b: zlib.decompress(b, -15), "deflate")):
        try:
            dec = fn(raw)
            candidates.append((to_text(dec), f"base64+{name}"))
        except Exception:
            pass
    best = None
    for txt, enc in candidates:
        r = printable_ratio(txt)
        if r > 0.92 and len(txt.strip()) >= 8:
            if best is None or r > best[2]:
                best = (txt, enc, r)
    if best:
        return best[0], best[1]
    if raw.startswith(b"MZ"):
        return "<<Ejecutable PE embebido en Base64>>", "base64->PE"
    return None


def normalize(text: str) -> str:
    """Deshace ofuscacion textual (backticks, 'a'+'b', -f, $env:ComSpec[4,15,25]). Nunca evalua."""
    def fmt(m):
        args = re.findall(r"""['"]([^'"\n]*)['"]""", m.group(3))
        out = re.sub(r"\{(\d+)\}", lambda k: args[int(k.group(1))] if int(k.group(1)) < len(args) else k.group(0), m.group(2))
        return "'" + out + "'"

    def var(m):
        val = KNOWN_VARS[m.group(1).lower()]
        idx = [int(i) for i in re.findall(r"\d+", m.group(2))]
        return "'" + "".join(val[i] for i in idx if i < len(val)) + "'"

    t = re.sub(r"`(?=[A-Za-z])", "", text)
    for _ in range(20):  # hasta que no cambie
        prev = t
        t = KNOWN_VAR_RE.sub(var, t)
        t = FORMAT_RE.sub(fmt, t)
        t = CONCAT_RE.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), t)
        if t == prev:
            break
    return t


def try_xor(raw: bytes, keys):
    for k in keys:
        dec = bytes(b ^ k for b in raw)
        txt = to_text(dec)
        if len(txt.strip()) >= 8 and printable_ratio(txt) > 0.95:
            return txt, k
    return None


def _js_unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": ""}.get(m.group(1), m.group(1)), s)


def clipboard_payloads(t: str):
    """Comandos que una pagina ClickFix copia al portapapeles."""
    out = [_js_unescape(m.group(2)) for m in CLIP_LITERAL_RE.finditer(t)]
    for m in CLIP_VAR_RE.finditer(t):
        v = re.search(r"""(?is)\b%s\s*=\s*(['"`])((?:\\.|(?!\1).)*)\1""" % re.escape(m.group(1)), t)
        if v:
            out.append(_js_unescape(v.group(2)))
    if re.search(r"(?i)execcommand\(\s*['\"]copy", t):
        out += [_js_unescape(m.group(2)) for m in TEXTAREA_VALUE_RE.finditer(t)]
    return [x for x in out if len(x.strip()) >= 6]


def defang(s: str) -> str:
    """hxxps://dominio[.]com: evita clics accidentales. Para listas de URLs/dominios/IPs."""
    return re.sub(r"\.(?=[A-Za-z0-9-]+\b)", "[.]", defang_scheme(s))


def defang_scheme(s: str) -> str:
    return re.sub(r"(?i)\bhttp(?=s?://)", "hxxp", s)


def decode_layers(text: str):
    """Decodificacion estatica iterativa. Nunca evalua codigo."""
    layers = []
    seen = {hashlib.sha1(text.encode("utf-8", "ignore")).hexdigest()}
    frontier = [text]
    depth = 0
    while frontier and depth < MAX_DECODE_DEPTH:
        depth += 1
        nxt = []
        for t in frontier:
            found = []
            for m in ENC_CMD_RE.finditer(t):
                r = try_b64(m.group(1))
                if r:
                    found.append(("-EncodedCommand " + r[1], r[0]))
            keys = sorted({int(k, 0) & 0xFF for k in XOR_KEY_RE.findall(t)})
            for m in B64_RE.finditer(t):
                r = try_b64(m.group(0))
                if r:
                    found.append(("Base64 " + r[1], r[0]))
                elif keys:
                    raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4))
                    x = try_xor(raw, keys)
                    if x:
                        found.append((f"Base64 + XOR {x[1]:#x}", x[0]))
            if keys:
                for m in BYTE_ARRAY_RE.finditer(t):
                    nums = [int(n) for n in re.findall(r"\d+", m.group(0))]
                    if all(n < 256 for n in nums):
                        x = try_xor(bytes(nums), keys)
                        if x:
                            found.append((f"bytes + XOR {x[1]:#x}", x[0]))
            for cmdline in clipboard_payloads(t):
                found.append(("comando copiado al portapapeles (ClickFix)", cmdline))
            for m in CHAR_ARRAY_RE.finditer(t):
                nums = re.findall(r"\d{2,3}", m.group(1))
                s = "".join(chr(int(n)) for n in nums if int(n) < 0x110000)
                if printable_ratio(s) > 0.9:
                    found.append(("[char] array", s))
            for m in NUM_ARRAY_RE.finditer(t):
                nums = [int(n) for n in re.findall(r"\d{2,3}", m.group(0))]
                if all(9 <= n < 127 for n in nums):
                    s = "".join(map(chr, nums))
                    if printable_ratio(s) > 0.95:
                        found.append(("array numerico ASCII", s))
            # cadenas invertidas: ' ... '[-1..-N] -join ''  o  -join ('...'[-1..-..])
            for m in re.finditer(r"""(?i)['"]([^'"]{12,})['"]\s*\[\s*-1\s*\.\.""", t):
                found.append(("cadena invertida", m.group(1)[::-1]))
            for label, dec in found:
                dec = normalize(dec)
                h = hashlib.sha1(dec.encode("utf-8", "ignore")).hexdigest()
                if h in seen:
                    continue
                seen.add(h)
                layers.append({"nivel": depth, "tipo": label, "contenido": dec})
                nxt.append(dec)
        frontier = nxt
    return layers


def extract_iocs(text: str) -> dict:
    urls = sorted({u.rstrip(".'\")") for u in URL_RE.findall(text)})
    bare = sorted({h for h in BARE_HOST_RE.findall(text) if not h.lower().startswith(("http", "-"))})
    domains = set()
    for u in urls:
        try:
            host = urllib.parse.urlsplit(u).hostname
            if host:
                domains.add(host.lower())
        except ValueError:
            pass
    for b in bare:
        domains.add(b.split("/")[0].lower())
    ips = set()
    for ip in IP_RE.findall(text):
        try:
            obj = ipaddress.ip_address(ip)
            if not (obj.is_loopback or obj.is_unspecified):
                ips.add(ip)
        except ValueError:
            pass
    return {
        "urls": urls + [f"(sin esquema) {b}" for b in bare],
        "dominios": sorted(domains),
        "ips": sorted(ips),
        "rutas": sorted(set(WINPATH_RE.findall(text)))[:60],
        "registro": sorted(set(REG_RE.findall(text)))[:60],
    }


def scan_rules(text: str):
    hits = []
    for sev, cat, desc, rx in COMPILED_RULES:
        m = rx.search(text)
        if m:
            s = max(0, m.start() - 60)
            snippet = text[s:m.end() + 60].replace("\n", " ").strip()
            hits.append({"severidad": sev, "categoria": cat, "descripcion": desc, "evidencia": snippet[:200]})
    hits.sort(key=lambda h: SEV_ORDER[h["severidad"]])
    return hits


def verdict(hits) -> str:
    sevs = [h["severidad"] for h in hits]
    if "CRITICA" in sevs or sevs.count("ALTA") >= 3:
        return "MALICIOSO (muy probable)"
    if "ALTA" in sevs:
        return "SOSPECHOSO"
    if sevs:
        return "Revisar manualmente"
    return "Sin indicadores conocidos (no implica que sea seguro)"


# --------------------------------------------------------------------------
# Parseo de comandos tipo "cradle"
# --------------------------------------------------------------------------
def extract_url_from_command(line: str):
    m = URL_RE.search(line)
    if m:
        return m.group(1).rstrip("'\")")
    m = BARE_HOST_RE.search(line)
    if m:
        return "https://" + m.group(1)
    return None


def guess_ua(line: str) -> str:
    l = line.lower()
    if re.search(r"\b(curl|wget)\b", l) and "|" in l and re.search(r"\b(sh|bash)\b", l):
        return "curl"
    if re.search(r"\b(irm|iwr|invoke-restmethod|invoke-webrequest|iex|powershell)\b", l):
        return "powershell"
    return "powershell"


# --------------------------------------------------------------------------
# Analisis + informe
# --------------------------------------------------------------------------
def analyze_bytes(data: bytes, meta: dict) -> dict:
    sha256 = hashlib.sha256(data).hexdigest()
    ftype = detect_type(data)
    report = {
        "fecha_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sha256": sha256,
        "md5": hashlib.md5(data).hexdigest(),
        "tamano": len(data),
        "tipo": ftype,
        "entropia": round(entropy(data), 3),
        **meta,
    }
    if "Texto" in ftype or ftype == "HTML":
        text = to_text(data)
        norm = normalize(text)
        layers = decode_layers(norm)
        corpus = "\n".join([text] + ([norm] if norm != text else []) + [l["contenido"] for l in layers])
        report["capas_decodificadas"] = layers
        report["iocs"] = extract_iocs(corpus)
        report["hallazgos"] = scan_rules(corpus)
        report["veredicto"] = verdict(report["hallazgos"])
        report["_texto"] = text
    else:
        strings = re.findall(rb"[\x20-\x7e]{6,}", data)
        txt = "\n".join(s.decode() for s in strings[:20000])
        report["iocs"] = extract_iocs(txt)
        report["hallazgos"] = scan_rules(txt)
        base = verdict(report["hallazgos"])
        if ftype.startswith("Ejecutable"):
            base = "BINARIO EJECUTABLE descargado por script: tratar como MALICIOSO hasta probar lo contrario"
        report["veredicto"] = base
        report["capas_decodificadas"] = []
    return report


def render_markdown(r: dict) -> str:
    out = [f"# Informe de muestra {r['sha256'][:16]}", "",
           f"**Veredicto:** {r['veredicto']}", ""]
    out += ["| Campo | Valor |", "|---|---|"]
    for k in ("fecha_utc", "url", "url_final", "status", "user_agent", "tipo", "tamano", "entropia", "sha256", "md5"):
        if k in r:
            out.append(f"| {k} | `{r[k]}` |")
    if r.get("redirecciones"):
        out += ["", "## Redirecciones"] + [f"- {x['codigo']} -> `{x['a']}`" for x in r["redirecciones"]]
    out += ["", "## Hallazgos"]
    if r["hallazgos"]:
        for h in r["hallazgos"]:
            out.append(f"- **[{h['severidad']}] {h['categoria']}**: {h['descripcion']}  \n  `{defang_scheme(h['evidencia'])}`")
    else:
        out.append("- Ninguno")
    out += ["", "## IOCs"]
    for k, v in r["iocs"].items():
        if v:
            out.append(f"**{k}**")
            show = defang if k in ("urls", "dominios", "ips") else (lambda x: x)
            out += [f"- `{show(x)}`" for x in v]
    if r.get("capas_decodificadas"):
        out += ["", "## Capas decodificadas"]
        for i, l in enumerate(r["capas_decodificadas"], 1):
            prev = defang_scheme(l["contenido"][:600]).replace("```", "'''")
            out += [f"### Capa {i} (nivel {l['nivel']}, {l['tipo']})", "```", prev, "```"]
    out += ["", "---", "Analisis estatico. Nada fue ejecutado. Para comportamiento real usar VM desechable."]
    return "\n".join(out)
