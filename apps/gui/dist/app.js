// Toutes les données sont insérées avec textContent uniquement (ADR-034).
const invoke = () => window.__TAURI__.core.invoke;

function render(view) {
  document.getElementById("headline").textContent = view.headline;
  const coverage = document.getElementById("coverage");
  coverage.hidden = view.coverage === null;
  coverage.textContent = view.coverage === null ? "" : "Couverture : " + view.coverage;
  const list = document.getElementById("findings");
  list.replaceChildren();
  for (const f of view.findings) {
    const li = document.createElement("li");
    li.className = f.severity;
    li.textContent = (f.severity === "malicious" ? "MENACE" : "SUSPECT") +
      " : " + f.path + " -> " + f.name + " (score " + f.score + ")";
    list.appendChild(li);
  }
  document.getElementById("go").disabled = view.running;
}

function showError(message) {
  const box = document.getElementById("error");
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
  document.getElementById("scan-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    showError(null);
    try {
      await invoke()("start_scan", { path: document.getElementById("path").value });
    } catch (e) {
      showError(String(e));
    }
    await refresh();
  });
  refresh();
  setInterval(refresh, 250);
});
