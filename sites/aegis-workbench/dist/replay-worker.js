/* All record processing stays in the worker. The CDN supplies only the Python runtime. */
const runtime = "https://cdn.jsdelivr.net/pyodide/v0.28.3/full/";
self.onmessage = async ({data}) => {
  try {
    if (!Array.isArray(data.alerts) || !data.alerts.length || data.alerts.length > 10000) {
      throw new Error("Import between 1 and 10,000 records.");
    }
    importScripts(runtime + "pyodide.js");
    const py = await loadPyodide({indexURL: runtime, packages: ["networkx", "pyyaml", "jinja2"]});
    const source = await fetch(new URL("engine.zip", self.location.href));
    if (!source.ok) throw new Error("Could not load the AEGIS engine bundle.");
    py.unpackArchive(await source.arrayBuffer(), "zip");
    py.globals.set("records_json", JSON.stringify(data.alerts));
    py.globals.set("input_kind", data.input_kind || "alerts");
    const output = py.runPython(`
import json
from aegis.cases import build_cases, case_bundle
cases, rejected = build_cases(json.loads(records_json), input_kind=input_kind)
json.dumps({"bundles": [case_bundle(case, []) for case in cases], "rejected": rejected})
`);
    self.postMessage(JSON.parse(output));
  } catch (err) {
    self.postMessage({error: "Replay failed. " + err.message});
  }
};

