// Interfaz del sitio. El analisis lo hace analizador.py (el mismo de la terminal) via Pyodide.
// Regla: todo texto que viene de la muestra se pone con textContent, nunca con innerHTML.
"use strict";

const $ = (id) => document.getElementById(id);
const SEV_CLASS = { CRITICA: "crit", ALTA: "high", MEDIA: "med", BAJA: "low" };
let py, A;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

// En GitHub Pages (usuario.github.io/repo) el enlace apunta al repo.
(function repoLink() {
  const m = location.hostname.match(/^([\w-]+)\.github\.io$/);
  const repo = location.pathname.split("/")[1];
  if (m && repo) $("repo").href = `https://github.com/${m[1]}/${repo}`;
})();

async function boot() {
  try {
    $("status").textContent = "Descargando Python para el navegador (solo la primera vez, ~10 MB)…";
    py = await loadPyodide();
    const src = await (await fetch("analizador.py", { cache: "no-cache" })).text();
    py.FS.writeFile("analizador.py", src);
    py.runPython("import sys; sys.path.insert(0, '.'); import analizador, json");
    A = py.pyimport("analizador");
    $("go").disabled = false;
    $("go").textContent = "Analizar";
    $("status").textContent = "";
  } catch (e) {
    $("go").textContent = "No se pudo cargar";
    $("status").textContent = "Error cargando el analizador: " + e;
  }
}

function analyze(bytes, origen) {
  py.globals.set("_data", bytes);
  py.globals.set("_origen", origen);
  const json = py.runPython(
    "r = analizador.analyze_bytes(bytes(_data.to_py()), {'origen': _origen}); r.pop('_texto', None); json.dumps(r)"
  );
  return JSON.parse(json);
}

function render(r, rawText) {
  const out = $("out");
  out.replaceChildren();
  out.hidden = false;

  const bad = r.veredicto.startsWith("MALICIOSO") || r.veredicto.startsWith("BINARIO");
  const warn = r.veredicto.startsWith("SOSPECHOSO");
  const v = el("div", "verdict " + (bad ? "crit" : warn ? "high" : "ok"));
  v.append(el("span", "label", "Veredicto"), el("strong", null, r.veredicto));
  out.append(v);

  // Un cradle de una linea: no podemos descargar la URL desde el navegador.
  const isCradle = rawText && rawText.trim().split("\n").length <= 3 && !rawText.includes("<") &&
    /\b(irm|iwr|invoke-restmethod|invoke-webrequest|curl|wget)\b/i.test(rawText);
  const url = isCradle ? A.extract_url_from_command(rawText) : null;
  if (url) {
    const box = el("div", "note");
    box.append(
      el("p", null, "Este comando descarga y ejecuta un script desde internet. El navegador no puede bajarlo por ti (los sitios lo bloquean). Para ver el script sin ejecutarlo usa la versión de terminal:"),
      el("pre", null, `python safe_terminal.py "${rawText.trim()}"`),
      el("p", null, "o descárgalo como texto (no se ejecuta) y luego abre muestra.txt aquí:"),
      el("pre", null, `curl.exe -A "WindowsPowerShell/5.1" -o muestra.txt "${url}"`),
    );
    out.append(box);
  }

  out.append(el("h2", null, "Qué intenta hacer"));
  if (!r.hallazgos.length) out.append(el("p", "muted", "No encontré patrones conocidos."));
  const ul = el("ul", "hits");
  for (const h of r.hallazgos) {
    const li = el("li");
    li.append(el("span", "sev " + SEV_CLASS[h.severidad], h.severidad),
              el("span", "cat", h.categoria + ": " + h.descripcion),
              el("code", "ev", A.defang_scheme(h.evidencia)));
    ul.append(li);
  }
  out.append(ul);

  const names = { urls: "URLs", dominios: "Dominios", ips: "IPs", rutas: "Rutas de archivos", registro: "Registro de Windows" };
  const iocKeys = Object.keys(names).filter((k) => r.iocs[k] && r.iocs[k].length);
  if (iocKeys.length) {
    out.append(el("h2", null, "Indicadores (desactivados para que no se puedan abrir)"));
    for (const k of iocKeys) {
      out.append(el("h3", null, names[k]));
      const l = el("ul", "iocs");
      for (const x of r.iocs[k]) l.append(el("li", null, ["urls", "dominios", "ips"].includes(k) ? A.defang(x) : x));
      out.append(l);
    }
  }

  if (r.capas_decodificadas.length) {
    out.append(el("h2", null, `Capas ocultas reveladas (${r.capas_decodificadas.length})`));
    for (const [i, c] of r.capas_decodificadas.entries()) {
      const d = el("details");
      d.append(el("summary", null, `Capa ${i + 1}: ${c.tipo}`), el("pre", null, A.defang_scheme(c.contenido.slice(0, 20000))));
      out.append(d);
    }
  }

  out.append(el("h2", null, "Huella"));
  const t = el("table");
  for (const [k, label] of [["tipo", "Tipo"], ["tamano", "Tamaño (bytes)"], ["entropia", "Entropía"], ["sha256", "SHA-256"], ["md5", "MD5"]]) {
    const tr = el("tr");
    tr.append(el("th", null, label), el("td", null, String(r[k])));
    t.append(tr);
  }
  out.append(t);
  const vt = el("a", null, "Buscar este SHA-256 en VirusTotal (solo se envía el hash)");
  vt.href = "https://www.virustotal.com/gui/file/" + r.sha256;
  vt.rel = "noopener noreferrer";
  vt.target = "_blank";
  const p = el("p");
  p.append(vt);
  out.append(p);
  out.scrollIntoView({ behavior: "smooth" });
}

function run(bytes, origen, text) {
  try {
    render(analyze(bytes, origen), text);
  } catch (e) {
    $("status").textContent = "Error al analizar: " + e;
  }
}

$("go").addEventListener("click", () => {
  const text = $("src").value;
  if (!text.trim()) return;
  run(new TextEncoder().encode(text), "pegado", text);
});

$("file").addEventListener("change", async (ev) => {
  const f = ev.target.files[0];
  if (!f || !A) return;
  if (f.size > 25 * 1024 * 1024) return ($("status").textContent = "Archivo demasiado grande (máx. 25 MB).");
  run(new Uint8Array(await f.arrayBuffer()), "archivo: " + f.name, null);
});

boot();
