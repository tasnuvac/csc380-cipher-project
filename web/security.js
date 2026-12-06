const panel = document.querySelector("#security-panel");
const keyFields = document.querySelector("#key-fields");
const count = document.querySelector("#security-count");
const combinations = document.querySelector("#security-combinations");
const statsError = document.querySelector("#stats-error");
const demoButton = document.querySelector("#run-security-demo");
const demoResult = document.querySelector("#demo-result");
const demoError = document.querySelector("#demo-error");
const demoNote = document.querySelector("#demo-note");
const measurements = demoResult.querySelector(".security-results");
const recoveredText = document.querySelector("#demo-plaintext");
const message = document.querySelector("#message");
let latestEncryption = null;

async function requestAnalysis(path, data) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

async function updateStats() {
  if (!panel.open) return;
  const keys = Array.from(keyFields.querySelectorAll("input"), (input) => input.value);
  count.textContent = keys.length;
  combinations.textContent = "…";
  statsError.textContent = "";
  try {
    const stats = await requestAnalysis("/api/security/stats", { keys });
    // A newer add/remove click may have changed the count while this was loading.
    if (stats.key_count !== keyFields.childElementCount) return;
    combinations.textContent = stats.combinations;
  } catch {
    if (keys.length === keyFields.childElementCount) {
      statsError.textContent = "Could not load the key statistics. Reopen the panel to try again.";
    }
  }
}

panel.addEventListener("toggle", updateStats);
new MutationObserver(updateStats).observe(keyFields, { childList: true });

export function setEncryption(encryption = null) {
  latestEncryption = encryption;
  demoButton.disabled = !encryption;
  demoResult.hidden = !encryption;
  measurements.hidden = true;
  demoError.textContent = "";
  document.querySelector("#demo-ciphertext").textContent = encryption?.ciphertext ?? "";
  recoveredText.textContent = "—";
  if (keyFields.childElementCount !== 3) {
    demoNote.textContent = "Use exactly three keys for this demo.";
  } else if ((message.value.match(/[a-zA-Z]/g) || []).length < 3) {
    demoNote.textContent = "Include at least three English letters (A–Z) and encrypt.";
  } else {
    demoNote.textContent = encryption
      ? "Each candidate is checked against your original message."
      : "Encrypt the current message first.";
  }
}

setEncryption();
demoButton.addEventListener("click", async () => {
  const encryption = latestEncryption;
  if (!encryption) return;
  demoButton.disabled = true;
  measurements.hidden = true;
  recoveredText.textContent = "…";
  demoError.textContent = "";
  try {
    const demo = await requestAnalysis("/api/security/demo", encryption);
    if (latestEncryption !== encryption) return;
    recoveredText.textContent = demo.plaintext;
    document.querySelector("#demo-keys").textContent = demo.keys.join(", ");
    document.querySelector("#demo-attempts").textContent = demo.attempts.toLocaleString();
    document.querySelector("#demo-time").textContent = `${(demo.seconds * 1000).toFixed(2)} ms`;
    measurements.hidden = false;
  } catch (error) {
    if (latestEncryption !== encryption) return;
    recoveredText.textContent = "—";
    demoError.textContent = error.message;
  } finally {
    if (latestEncryption === encryption) demoButton.disabled = false;
  }
});
