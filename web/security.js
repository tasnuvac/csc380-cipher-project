const panel = document.querySelector("#security-panel");
const keyFields = document.querySelector("#key-fields");
const count = document.querySelector("#security-count");
const combinations = document.querySelector("#security-combinations");
const entropy = document.querySelector("#security-entropy");
const statsError = document.querySelector("#stats-error");
const demoButton = document.querySelector("#run-security-demo");
const demoResult = document.querySelector("#demo-result");
const demoError = document.querySelector("#demo-error");

async function requestAnalysis(path, data) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  if (!response.ok) throw new Error("Analysis request failed");
  return response.json();
}

async function updateStats() {
  if (!panel.open) return;
  const keys = Array.from(keyFields.querySelectorAll("input"), (input) => input.value);
  count.textContent = keys.length;
  combinations.textContent = "…";
  entropy.textContent = "…";
  statsError.textContent = "";
  try {
    const stats = await requestAnalysis("/api/security/stats", { keys });
    // A newer add/remove click may have changed the count while this was loading.
    if (stats.key_count !== keyFields.childElementCount) return;
    combinations.textContent = stats.combinations;
    entropy.textContent = `${stats.entropy_bits.toFixed(2)} bits`;
  } catch {
    if (keys.length === keyFields.childElementCount) {
      statsError.textContent = "Could not load the key statistics. Reopen the panel to try again.";
    }
  }
}

panel.addEventListener("toggle", updateStats);
new MutationObserver(updateStats).observe(keyFields, { childList: true });

demoButton.addEventListener("click", async () => {
  demoButton.disabled = true;
  demoResult.hidden = true;
  demoError.textContent = "";
  try {
    const demo = await requestAnalysis("/api/security/demo");
    document.querySelector("#demo-plaintext").textContent = demo.plaintext;
    document.querySelector("#demo-ciphertext").textContent = demo.ciphertext;
    document.querySelector("#demo-keys").textContent = demo.keys.join(", ");
    document.querySelector("#demo-attempts").textContent = demo.attempts.toLocaleString();
    document.querySelector("#demo-time").textContent = `${(demo.seconds * 1000).toFixed(2)} ms`;
    demoResult.hidden = false;
  } catch {
    demoError.textContent = "Could not run the demo. Check that the local server is running and try again.";
  } finally {
    demoButton.disabled = false;
  }
});
