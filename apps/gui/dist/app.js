// Toutes les données sont insérées avec textContent uniquement (ADR-034).
const invoke = () => window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

const PHASES = {
  idle: "En attente",
  running: "Analyse en cours",
  finished: "Terminé",
  failed: "Échoué",
};

function count(id, value) {
  $(id).textContent = String(value);
}

function render(view) {
  $("headline").textContent = view.headline;
  const pill = $("phase");
  pill.textContent = PHASES[view.phase] || "";
  const incomplete = view.failed > 0 || (view.coverage !== null &&
    (view.coverage.skipped + view.coverage.unparseable + view.coverage.rules_incomplete) > 0);
  let shown = view.phase;
  if (view.phase === "finished") {
    shown = view.malicious > 0 ? "threat" : incomplete ? "partial" : "finished";
  }
  pill.className = "pill phase-" + shown;
  $("progress").className = "progress " + view.phase;

  $("root").hidden = view.root === null;
  $("root").textContent = view.root === null ? "" : "Dossier : " + view.root;
  count("analyzed", view.analyzed);
  count("malicious", view.malicious);
  count("suspicious", view.suspicious);

  count("cov-failed", view.failed);
  const cov = view.coverage;
  count("cov-skipped", cov === null ? "-" : cov.skipped);
  count("cov-unparseable", cov === null ? "-" : cov.unparseable);
  count("cov-rules", cov === null ? "-" : cov.rules_incomplete);

  $("engine-version").textContent = view.engine.version;
  $("engine-os").textContent = view.engine.os;
  $("engine-arch").textContent = view.engine.arch;

  const list = $("findings");
  list.replaceChildren();
  for (const f of view.findings) {
    const li = document.createElement("li");
    li.className = f.severity;
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = f.severity === "malicious" ? "MENACE" : "SUSPECT";
    const name = document.createElement("span");
    name.className = "finding-name";
    name.textContent = f.name + " (score " + f.score + ")";
    const path = document.createElement("span");
    path.className = "finding-path";
    path.textContent = f.path;
    li.append(badge, name, path);
    list.appendChild(li);
  }
  $("no-findings").hidden = !(view.phase === "finished" && view.findings.length === 0);
  $("sources").textContent = view.sources;
  $("go").disabled = view.running;
}

function showError(message) {
  const box = $("error");
  box.hidden = message === null;
  box.textContent = message === null ? "" : message;
}

async function refresh() {
  try {
    render(JSON.parse(await invoke()("get_state")));
  } catch (e) {
    showError(String(e));
  }
}

window.addEventListener("DOMContentLoaded", () => {
  $("scan-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    showError(null);
    try {
      await invoke()("start_scan", {
        path: $("path").value,
        db: $("db").value,
        trust: $("trust").value,
        rules: $("rules").value,
      });
    } catch (e) {
      showError(String(e));
    }
    await refresh();
  });
  refresh();
  setInterval(refresh, 250);
});
