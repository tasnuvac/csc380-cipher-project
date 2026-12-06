import { setEncryption } from "./security.js";

const form = document.querySelector("#cipher-form");
const message = document.querySelector("#message");
const keyFields = document.querySelector("#key-fields");
const addKey = document.querySelector("#add-key");
const removeKey = document.querySelector("#remove-key");
const error = document.querySelector("#error");
const result = document.querySelector("#result");
const resultLabel = document.querySelector("#result-label");
const reuseResult = document.querySelector("#reuse-result");
const stepsBody = document.querySelector("#steps-body");
const actionButtons = form.querySelectorAll('button[type="submit"]');
const minimumKeys = keyFields.childElementCount;
let inputRevision = 0;

function invalidateEncryption() {
  inputRevision++;
  setEncryption();
}

form.addEventListener("input", invalidateEncryption);

addKey.addEventListener("click", () => {
  const label = document.createElement("label");
  label.textContent = `Key ${keyFields.childElementCount + 1} `;

  const input = document.createElement("input");
  input.type = "text";
  input.inputMode = "numeric";
  input.className = "key-input";

  label.append(input);
  keyFields.append(label);
  invalidateEncryption();
  removeKey.hidden = false;
  input.focus();
});

removeKey.addEventListener("click", () => {
  keyFields.lastElementChild.remove();
  invalidateEncryption();
  removeKey.hidden = keyFields.childElementCount === minimumKeys;
  if (removeKey.hidden) addKey.focus();
});

reuseResult.addEventListener("click", () => {
  message.value = result.value;
  invalidateEncryption();
  message.focus();
});

function renderSteps(steps, emptyMessage) {
  const rows = document.createDocumentFragment();

  for (const step of steps) {
    const row = document.createElement("tr");
    for (const field of ["number", "input", "key", "formula", "output"]) {
      const cell = row.insertCell();
      cell.textContent = step[field];
    }
    rows.append(row);
  }

  if (!steps.length) {
    const row = document.createElement("tr");
    const cell = row.insertCell();
    cell.colSpan = 5;
    cell.className = "table-note";
    cell.textContent = emptyMessage;
    rows.append(row);
  }

  stepsBody.replaceChildren(rows);
  stepsBody.closest(".table-scroll").scrollTop = 0;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const operation = event.submitter?.value || "encrypt";
  const keys = Array.from(keyFields.querySelectorAll(".key-input"), (input) => input.value);
  const plaintext = message.value;
  invalidateEncryption();
  const revision = inputRevision;

  error.textContent = "";
  actionButtons.forEach((button) => { button.disabled = true; });
  try {
    const response = await fetch("/api/transform", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ operation, message: plaintext, keys }),
    });
    const data = await response.json();

    if (!response.ok) {
      showError(data.error);
      return;
    }

    resultLabel.textContent = operation === "encrypt" ? "Ciphertext" : "Plaintext";
    result.value = data.result;
    reuseResult.disabled = false;
    renderSteps(data.steps, "No letters were shifted.");
    if (operation === "encrypt" && revision === inputRevision) {
      setEncryption({ plaintext, ciphertext: data.result, key_count: keys.length, receipt: data.receipt });
    }
  } catch {
    showError("Could not reach the cipher server. Check that python3 app.py is running.");
  } finally {
    actionButtons.forEach((button) => { button.disabled = false; });
  }
});

function showError(message) {
  error.textContent = message;
  resultLabel.textContent = "Result";
  result.value = "";
  reuseResult.disabled = true;
  renderSteps([], "Correct the input to see the steps.");
}
