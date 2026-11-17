// Toutes les données sont insérées avec textContent : jamais innerHTML.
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
}

window.addEventListener("DOMContentLoaded", async () => {
  const invoke = window.__TAURI__.core.invoke;
  render(JSON.parse(await invoke("get_state")));
});
