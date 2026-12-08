const panel = document.querySelector("#security-panel");
const keyFields = document.querySelector("#key-fields");
const count = document.querySelector("#security-count");
const combinations = document.querySelector("#security-combinations");
const maximum = document.querySelector("#demo-maximum");
const statsError = document.querySelector("#stats-error");
const demoButton = document.querySelector("#run-security-demo");
const demoResult = document.querySelector("#demo-result");
const demoError = document.querySelector("#demo-error");
const demoNote = document.querySelector("#demo-note");
const measurements = demoResult.querySelector(".security-results");
const recoveredText = document.querySelector("#demo-plaintext");
const conclusion = document.querySelector("#demo-conclusion");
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
  maximum.textContent = "…";
  statsError.textContent = "";
  try {
    const stats = await requestAnalysis("/api/security/stats", { keys });
    // A newer add/remove click may have changed the count while this was loading.
    if (stats.key_count !== keyFields.childElementCount) return;
    combinations.textContent = stats.combinations;
    maximum.textContent = stats.combinations;
  } catch {
    if (keys.length === keyFields.childElementCount) {
      statsError.textContent = "Could not load the key statistics. Reopen the panel to try again.";
    }
  }
}

panel.addEventListener("toggle", updateStats);
new MutationObserver(updateStats).observe(keyFields, { childList: true });

// How many letters it takes before every key in the sequence has been used once
function lettersNeeded(keyCount, sequence) {
  if (!sequence || !sequence.length) return keyCount;
  const seen = new Set();
  for (let i = 0; i < sequence.length; i++) {
    seen.add(sequence[i]);
    if (seen.size === keyCount) return i + 1;
  }
  return sequence.length;
}

export function setEncryption(encryption = null, sequence = null) {
  const keyCount = keyFields.childElementCount;
  const needed = lettersNeeded(keyCount, sequence);
  let reason = "";
  if (keyCount > 5) {
    reason = "With six or more keys, the search space is too large for an interactive attack.";
  } else if ((message.value.match(/[a-zA-Z]/g) || []).length < needed) {
    reason = `Include at least ${needed} English letters (A–Z), then encrypt.`;
  } else if (!encryption) {
    reason = "Encrypt the current message first.";
  } else if (!encryption.receipt) {
    reason = "Encryption succeeded, but the server did not confirm it for the attack. Restart python3 app.py, reload this page, and encrypt again.";
  }
  latestEncryption = reason ? null : encryption;
  demoNote.textContent = reason;
  demoButton.disabled = !latestEncryption;
  demoResult.hidden = !latestEncryption;
  measurements.hidden = true;
  conclusion.hidden = true;
  demoError.textContent = "";
  document.querySelector("#demo-ciphertext").textContent = latestEncryption?.ciphertext ?? "";
  recoveredText.textContent = "—";
}

setEncryption();
demoButton.addEventListener("click", async () => {
  const encryption = latestEncryption;
  if (!encryption) return;
  demoButton.disabled = true;
  demoNote.textContent = "Searching key combinations…";
  measurements.hidden = true;
  conclusion.hidden = true;
  recoveredText.textContent = "…";
  demoError.textContent = "";
  try {
    const demo = await requestAnalysis("/api/security/demo", encryption);
    if (latestEncryption !== encryption) return;
    if (!demo.total_combinations) {
      throw new Error("Restart python3 app.py, reload the page, and encrypt again to use the updated attack.");
    }
    const percent = (demo.attempts / demo.total_combinations).toLocaleString(undefined, {
      style: "percent", minimumFractionDigits: 2, maximumFractionDigits: 2,
    });
    recoveredText.textContent = demo.plaintext;
    document.querySelector("#demo-keys").textContent = demo.keys.join(", ");
    document.querySelector("#demo-attempts").textContent =
      `${demo.attempts.toLocaleString()} of ${demo.total_combinations.toLocaleString()}`;
    document.querySelector("#demo-time").textContent = `${(demo.seconds * 1000).toFixed(2)} ms`;
    measurements.hidden = false;
    conclusion.textContent = `Keys recovered after searching ${percent} of the key space.`;
    conclusion.hidden = false;
  } catch (error) {
    if (latestEncryption !== encryption) return;
    recoveredText.textContent = "—";
    demoError.textContent = error.message;
  } finally {
    if (latestEncryption === encryption) {
      demoButton.disabled = false;
      demoNote.textContent = "";
    }
  }
});
