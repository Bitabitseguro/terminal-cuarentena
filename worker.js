// Corre Pyodide fuera del hilo principal para que la página no se congele con archivos grandes.
// El análisis lo hace analizador.py, el mismo archivo que usa la terminal.
"use strict";
importScripts("vendor/pyodide/pyodide.js");

const ready = (async () => {
  const py = await loadPyodide({ indexURL: new URL("vendor/pyodide/", self.location).href });
  for (const f of ["analizador.py", "reglas.json"]) {
    const res = await fetch(f, { cache: "no-cache" });
    if (!res.ok) throw new Error(`${f}: HTTP ${res.status}`);
    py.FS.writeFile(f, await res.text());
  }
  py.runPython("import sys; sys.path.insert(0, '.'); import analizador");
  return py;
})();

ready.then(() => postMessage({ type: "ready" }), (e) => postMessage({ type: "error", error: String(e) }));

onmessage = async ({ data }) => {
  try {
    const py = await ready;
    py.globals.set("_data", data.bytes);
    py.globals.set("_origen", data.origen);
    py.globals.set("_texto", data.text ?? null);
    const json = py.runPython(
      "analizador.vista_web(analizador.analyze_bytes(bytes(_data.to_py()), {'origen': _origen}), _texto)"
    );
    postMessage({ type: "result", report: JSON.parse(json) });
  } catch (e) {
    postMessage({ type: "result", error: String(e) });
  }
};
