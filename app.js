// Interfaz del sitio. El análisis lo hace analizador.py dentro de worker.js (Pyodide).
// Regla: todo texto que viene de la muestra se pone con textContent, nunca con innerHTML.
"use strict";

const $ = (id) => document.getElementById(id);

const T = {
  es: {
    title: "Terminal de cuarentena",
    lead1: "¿Una página te pidió pegar un comando como",
    lead2: "en PowerShell, en Ejecutar (Win+R) o en la Terminal del Mac?",
    lead3: "No lo ejecutes.",
    lead4: "Pégalo aquí y te explico qué intenta hacer.",
    privacy: "Todo se analiza dentro de tu navegador. Nada se ejecuta y nada se envía a ningún servidor.",
    label: "Comando, script o código HTML de la página",
    loading: "Cargando analizador…",
    analyze: "Analizar",
    analyzing: "Analizando…",
    file: "o abre un archivo",
    copy: "Copiar informe",
    copied: "Informe copiado.",
    ranTitle: "¿Ya lo ejecutaste?",
    ran1: "Desconecta el equipo de internet.",
    ran2: "Haz un análisis sin conexión de Microsoft Defender (en Mac, revisa ~/Library/LaunchAgents).",
    ran3: "Desde otro dispositivo, cambia tus contraseñas, cierra todas las sesiones (correo, Discord, Steam, banco) y activa la verificación en dos pasos.",
    ran4: "Si tenías billeteras de criptomonedas, mueve los fondos a una billetera nueva.",
    static: "Análisis estático: muestra lo que el script intenta hacer, no lo que hace al ejecutarse. Un resultado limpio no garantiza que sea seguro.",
    source: "Código fuente y versión de terminal",
    other: "English",
    docTitle: "Terminal de cuarentena: analiza comandos irm | iex sin ejecutarlos",
    firstLoad: "Preparando el analizador (solo la primera vez tarda un poco)…",
    loadError: "No se pudo cargar el analizador: ",
    analyzeError: "Error al analizar: ",
    tooBig: "Archivo demasiado grande (máx. 25 MB).",
    verdict: "Veredicto",
    levels: {
      malicioso: "Malicioso (muy probable)",
      sospechoso: "Sospechoso",
      revisar: "Revisar con cuidado",
      limpio: "Sin indicadores conocidos (no garantiza que sea seguro)",
      binario: "Programa ejecutable: trátalo como malicioso hasta demostrar lo contrario",
    },
    known: (n) => `La URL es de un instalador conocido (${n}). Si la copiaste tú mismo desde su sitio oficial, probablemente es legítima. Si te la dio una página o un mensaje, desconfía.`,
    plain: "En palabras simples, esto:",
    none: "No encontré patrones conocidos de malware.",
    todo: "Qué hacer",
    cradle1: "Este comando descarga un script de internet y lo ejecuta al instante. El navegador no puede descargarlo por ti (los sitios lo bloquean). Para ver ese script sin ejecutarlo, usa la versión de terminal:",
    cradle2: "o descárgalo solo como texto (no se ejecuta) y luego ábrelo aquí con «abre un archivo»:",
    details: "Detalles técnicos",
    iocs: "Indicadores (desactivados para que no se puedan abrir)",
    iocNames: { urls: "URLs", dominios: "Dominios", ips: "IPs", rutas: "Rutas de archivos", registro: "Registro de Windows" },
    layers: (n) => `Código oculto revelado (${n} capas)`,
    layer: (i, t) => `Capa ${i}: ${t}`,
    print: "Huella",
    fields: { tipo: "Tipo", tamano: "Tamaño (bytes)", entropia: "Entropía", sha256: "SHA-256", md5: "MD5" },
    vt: "Buscar este SHA-256 en VirusTotal (solo se envía el hash)",
    sev: { CRITICA: "Crítica", ALTA: "Alta", MEDIA: "Media", BAJA: "Baja" },
  },
  en: {
    title: "Quarantine Terminal",
    lead1: "Did a web page ask you to paste a command like",
    lead2: "into PowerShell, the Run box (Win+R) or the Mac Terminal?",
    lead3: "Don't run it.",
    lead4: "Paste it here and I'll explain what it tries to do.",
    privacy: "Everything is analyzed inside your browser. Nothing is run and nothing is sent to any server.",
    label: "Command, script or HTML source of the page",
    loading: "Loading analyzer…",
    analyze: "Analyze",
    analyzing: "Analyzing…",
    file: "or open a file",
    copy: "Copy report",
    copied: "Report copied.",
    ranTitle: "Already ran it?",
    ran1: "Disconnect the computer from the internet.",
    ran2: "Run a Microsoft Defender Offline scan (on a Mac, check ~/Library/LaunchAgents).",
    ran3: "From another device, change your passwords, sign out of every session (email, Discord, Steam, bank) and turn on two-factor authentication.",
    ran4: "If you had crypto wallets, move the funds to a new wallet.",
    static: "Static analysis: it shows what the script tries to do, not what it does when run. A clean result does not guarantee it is safe.",
    source: "Source code and terminal version",
    other: "Español",
    docTitle: "Quarantine Terminal: analyze irm | iex commands without running them",
    firstLoad: "Preparing the analyzer (only slow the first time)…",
    loadError: "Could not load the analyzer: ",
    analyzeError: "Analysis error: ",
    tooBig: "File too large (max 25 MB).",
    verdict: "Verdict",
    levels: {
      malicioso: "Malicious (very likely)",
      sospechoso: "Suspicious",
      revisar: "Review carefully",
      limpio: "No known indicators (this does not guarantee it is safe)",
      binario: "Executable program: treat it as malicious until proven otherwise",
    },
    known: (n) => `The URL belongs to a well-known installer (${n}). If you copied it yourself from its official site, it is probably legitimate. If a web page or message gave it to you, be suspicious.`,
    plain: "In plain words, this:",
    none: "I found no known malware patterns.",
    todo: "What to do",
    cradle1: "This command downloads a script from the internet and runs it immediately. The browser can't download it for you (sites block that). To see that script without running it, use the terminal version:",
    cradle2: "or download it as text only (it won't run) and then open it here with “open a file”:",
    details: "Technical details",
    iocs: "Indicators (defanged so they can't be opened)",
    iocNames: { urls: "URLs", dominios: "Domains", ips: "IPs", rutas: "File paths", registro: "Windows registry" },
    layers: (n) => `Hidden code revealed (${n} layers)`,
    layer: (i, t) => `Layer ${i}: ${t}`,
    print: "Fingerprint",
    fields: { tipo: "Type", tamano: "Size (bytes)", entropia: "Entropy", sha256: "SHA-256", md5: "MD5" },
    vt: "Look up this SHA-256 on VirusTotal (only the hash is sent)",
    sev: { CRITICA: "Critical", ALTA: "High", MEDIA: "Medium", BAJA: "Low" },
  },
};

const params = new URLSearchParams(location.search);
let lang = params.get("lang") || localStorage.getItem("lang") || (navigator.language.startsWith("es") ? "es" : "en");
if (!T[lang]) lang = "es";
const t = () => T[lang];

let ready = false;
let last = null; // { report, text }

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function applyLang() {
  document.documentElement.lang = lang;
  document.title = t().docTitle;
  for (const n of document.querySelectorAll("[data-i18n]")) {
    const v = t()[n.dataset.i18n];
    if (typeof v === "string") n.textContent = v;
  }
  $("lang").textContent = t().other;
  $("go").textContent = ready ? t().analyze : t().loading;
  if (last) render(last.report, last.text);
}

$("lang").addEventListener("click", () => {
  lang = lang === "es" ? "en" : "es";
  localStorage.setItem("lang", lang);
  applyLang();
});

// --- worker -------------------------------------------------------------
const worker = new Worker("worker.js");
let pendingText = null;
$("status").textContent = t().firstLoad;

worker.onmessage = ({ data }) => {
  if (data.type === "ready") {
    ready = true;
    $("go").disabled = false;
    $("go").textContent = t().analyze;
    $("status").textContent = "";
  } else if (data.type === "error") {
    $("go").textContent = "—";
    $("status").textContent = t().loadError + data.error;
  } else if (data.type === "result") {
    $("go").disabled = false;
    $("go").textContent = t().analyze;
    if (data.error) {
      $("status").textContent = t().analyzeError + data.error;
      return;
    }
    $("status").textContent = "";
    last = { report: data.report, text: pendingText };
    render(data.report, pendingText);
    $("out").scrollIntoView({ behavior: "smooth" });
  }
};

function analyze(bytes, origen, text) {
  if (!ready) return;
  pendingText = text;
  $("go").disabled = true;
  $("go").textContent = t().analyzing;
  worker.postMessage({ bytes, origen, text }, [bytes.buffer]);
}

$("go").addEventListener("click", () => {
  const text = $("src").value;
  if (text.trim()) analyze(new TextEncoder().encode(text), "pegado", text);
});

$("file").addEventListener("change", async (ev) => {
  const f = ev.target.files[0];
  if (!f) return;
  if (f.size > 25 * 1024 * 1024) return void ($("status").textContent = t().tooBig);
  analyze(new Uint8Array(await f.arrayBuffer()), "archivo: " + f.name, null);
});

$("copy").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("out").innerText);
  $("status").textContent = t().copied;
});

// --- informe ------------------------------------------------------------
function render(r, rawText) {
  const L = t();
  const out = $("out");
  out.replaceChildren();
  out.hidden = false;
  $("tools").hidden = false;

  const cls = { malicioso: "crit", binario: "crit", sospechoso: "high", revisar: "med", limpio: "ok" }[r.nivel];
  const v = el("div", "verdict " + cls);
  v.append(el("span", "label", L.verdict), el("strong", null, L.levels[r.nivel]));
  out.append(v);
  if (r.instaladores_conocidos.length) out.append(el("p", "note", L.known(r.instaladores_conocidos.join(", "))));

  // Lo primero: explicación sin jerga y qué hacer.
  if (r.resumen[lang].length) {
    out.append(el("h2", null, L.plain));
    const ul = el("ul", "plain");
    for (const s of r.resumen[lang]) ul.append(el("li", null, s));
    out.append(ul);
  } else {
    out.append(el("p", "muted", L.none));
  }
  if (r.acciones[lang].length) {
    out.append(el("h2", null, L.todo));
    for (const [name, text] of r.acciones[lang]) {
      const d = el("div", "action");
      d.append(el("strong", null, name), el("p", null, text));
      out.append(d);
    }
  }

  if (r.cradle_url) {
    const box = el("div", "note");
    box.append(
      el("p", null, L.cradle1),
      el("pre", null, `python safe_terminal.py "${rawText.trim()}"`),
      el("p", null, L.cradle2),
      el("pre", null, `curl.exe -A "WindowsPowerShell/5.1" -o muestra.txt "${r.cradle_url}"`),
    );
    out.append(box);
  }

  // Detalles técnicos.
  out.append(el("h2", null, L.details));
  const ul = el("ul", "hits");
  for (const h of r.hallazgos) {
    const tx = h.i18n[lang];
    const li = el("li");
    li.append(el("span", "sev " + { CRITICA: "crit", ALTA: "high", MEDIA: "med", BAJA: "low" }[h.severidad], L.sev[h.severidad]),
              el("span", "cat", `${tx.categoria}: ${tx.tecnico}`),
              el("code", "ev", h.evidencia));
    ul.append(li);
  }
  out.append(ul);

  const iocKeys = Object.keys(L.iocNames).filter((k) => r.iocs[k] && r.iocs[k].length);
  if (iocKeys.length) {
    out.append(el("h3", null, L.iocs));
    for (const k of iocKeys) {
      const d = el("details");
      d.append(el("summary", null, `${L.iocNames[k]} (${r.iocs[k].length})`));
      const l = el("ul", "iocs");
      for (const x of r.iocs[k]) l.append(el("li", null, x));
      d.append(l);
      out.append(d);
    }
  }

  if (r.capas_decodificadas.length) {
    out.append(el("h3", null, L.layers(r.capas_decodificadas.length)));
    r.capas_decodificadas.forEach((c, i) => {
      const d = el("details");
      d.append(el("summary", null, L.layer(i + 1, c.tipo)), el("pre", null, c.contenido));
      out.append(d);
    });
  }

  out.append(el("h3", null, L.print));
  const tbl = el("table");
  for (const k of Object.keys(L.fields)) {
    const tr = el("tr");
    tr.append(el("th", null, L.fields[k]), el("td", null, String(r[k])));
    tbl.append(tr);
  }
  out.append(tbl);
  const vt = el("a", null, L.vt);
  vt.href = "https://www.virustotal.com/gui/file/" + r.sha256;
  vt.rel = "noopener noreferrer";
  vt.target = "_blank";
  const p = el("p");
  p.append(vt);
  out.append(p);
}

applyLang();
