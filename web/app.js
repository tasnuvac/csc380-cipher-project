import { setEncryption } from "./security.js";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const MIN_KEYS = 3;

const message = document.querySelector("#message");
const inputLabel = document.querySelector("#input-label");
const outputLabel = document.querySelector("#output-label");
const resultBox = document.querySelector("#result");
const resultSummary = document.querySelector("#result-summary");
const error = document.querySelector("#error");
const encryptButton = document.querySelector("#mode-encrypt");
const decryptButton = document.querySelector("#mode-decrypt");

let mode = "encrypt";
let lastResult = "";
let revision = 0; // goes up on every change, so old server replies get ignored

function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

// ---------------- KEYS ----------------
const keyFields = document.querySelector("#key-fields");
const addKeyButton = document.querySelector("#add-key");

// Key 3 -> "DEFGHIJKLMNOPQRSTUVWXYZABC"
function shiftedAlphabet(key) {
  return ALPHABET.slice(key) + ALPHABET.slice(0, key);
}

function keyInputs() {
  return Array.from(keyFields.querySelectorAll(".key-input"));
}

function updateKeyPreview(row) {
  const key = Number(row.querySelector(".key-input").value);
  row.querySelector(".preview").textContent =
    Number.isInteger(key) && key >= 1 && key <= 25 ? `A→${ALPHABET[key]} · ${shiftedAlphabet(key).slice(0, 6)}…` : "";
}

// Renumber C1, C2, C3... and only show Remove when there are more than 3 keys
function relabelKeys() {
  Array.from(keyFields.children).forEach((row, index) => {
    row.querySelector(".key-name").textContent = "C" + (index + 1);
    row.querySelector(".key-input").setAttribute("aria-label", `Key ${index + 1} (C${index + 1})`);
    row.querySelector(".remove").hidden = keyFields.childElementCount <= MIN_KEYS;
  });
}

function addKeyRow(value) {
  const row = makeElement("div", "key");
  row.append(makeElement("b", "key-name"));

  const stepper = makeElement("div", "stepper");
  const minus = makeElement("button", "", "−");
  const input = makeElement("input", "key-input");
  const plus = makeElement("button", "", "+");
  minus.type = plus.type = "button";
  minus.setAttribute("aria-label", "Decrease key");
  plus.setAttribute("aria-label", "Increase key");
  input.type = "text";
  input.inputMode = "numeric";
  input.value = value;
  stepper.append(minus, input, plus);

  // - and + wrap around between 1 and 25
  function change(amount) {
    const current = Number(input.value);
    const start = Number.isInteger(current) && current >= 1 && current <= 25 ? current : 1;
    input.value = ((start - 1 + amount + 25) % 25) + 1;
    updateKeyPreview(row);
    settingsChanged();
  }
  minus.addEventListener("click", () => change(-1));
  plus.addEventListener("click", () => change(1));
  input.addEventListener("input", () => {
    updateKeyPreview(row);
    settingsChanged();
  });

  const remove = makeElement("button", "remove", "Remove");
  remove.type = "button";
  remove.addEventListener("click", () => {
    const number = Array.from(keyFields.children).indexOf(row) + 1;
    row.remove();
    // take that key out of the sequence and shift the higher numbers down
    sequence = sequence.filter((n) => n !== number).map((n) => (n > number ? n - 1 : n));
    relabelKeys();
    drawSequence();
    settingsChanged();
  });

  row.append(stepper, makeElement("span", "preview"), remove);
  keyFields.append(row);
  updateKeyPreview(row);
}

addKeyButton.addEventListener("click", () => {
  const last = Number(keyInputs().at(-1)?.value) || 1;
  addKeyRow(((last + 6) % 25) + 1);
  sequence.push(keyFields.childElementCount); // a new key goes on the end of the sequence
  relabelKeys();
  drawSequence();
  settingsChanged();
});

// ---------------- SEQUENCE ----------------
// Key numbers in the order they're used. [1, 3, 2] means C1, C3, C2, C1, C3, C2, ...
const sequenceChips = document.querySelector("#sequence-chips");
const sequenceAdd = document.querySelector("#sequence-add");
const sequenceClear = document.querySelector("#sequence-clear");
let sequence = [1, 2, 3];

function sequenceName(order) {
  return order.map((number) => "C" + number).join("");
}

function drawSequence(currentPosition = -1) {
  sequenceChips.replaceChildren();
  if (!sequence.length) {
    sequenceChips.append(makeElement("span", "hint", "Empty. Add keys below."));
  }
  sequence.forEach((number, index) => {
    const chip = makeElement("span", index === currentPosition ? "chip current" : "chip", "C" + number);
    const remove = makeElement("button", "", "×");
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove C${number} from position ${index + 1}`);
    remove.addEventListener("click", () => {
      sequence.splice(index, 1);
      drawSequence();
      settingsChanged();
    });
    chip.append(remove);
    sequenceChips.append(chip);
  });

  // One "+ C1", "+ C2", ... button for each key
  sequenceAdd.replaceChildren();
  for (let number = 1; number <= keyFields.childElementCount; number++) {
    const button = makeElement("button", "primary", "+ C" + number);
    button.type = "button";
    button.addEventListener("click", () => {
      sequence.push(number);
      drawSequence();
      settingsChanged();
    });
    sequenceAdd.append(button);
  }
}

sequenceClear.addEventListener("click", () => {
  sequence = [];
  drawSequence();
  settingsChanged();
});

// ---------------- MODE ----------------
function setMode(newMode) {
  mode = newMode;
  encryptButton.setAttribute("aria-pressed", mode === "encrypt");
  decryptButton.setAttribute("aria-pressed", mode === "decrypt");
  inputLabel.textContent = mode === "encrypt" ? "Plaintext" : "Ciphertext";
  outputLabel.textContent = mode === "encrypt" ? "Ciphertext" : "Plaintext";
  settingsChanged();
}

encryptButton.addEventListener("click", () => setMode("encrypt"));
decryptButton.addEventListener("click", () => setMode("decrypt"));
message.addEventListener("input", settingsChanged);

// ---------------- TALKING TO THE SERVER ----------------
// The result updates as you type. A short wait means we don't call the server on every single keystroke.
let timer = null;

function settingsChanged() {
  revision++;
  setEncryption(null, sequence);
  clearTimeout(timer);
  timer = setTimeout(runCipher, 150);
}

async function runCipher() {
  const myRevision = revision;
  const keys = keyInputs().map((input) => input.value);
  const order = [...sequence];
  const text = message.value;

  if (!text.trim()) {
    showError("");
    return;
  }

  try {
    const response = await fetch("/api/transform", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ operation: mode, message: text, keys, sequence: order }),
    });
    const data = await response.json();
    if (myRevision !== revision) return; // something changed while we waited

    if (!response.ok) {
      showError(data.error);
      return;
    }

    error.textContent = "";
    lastResult = data.result;
    resultSummary.textContent =
      `${data.steps.length} letters · ${keys.length} keys · sequence ${sequenceName(order)}`;
    showWorking({
      operation: mode,
      input: text,
      output: data.result,
      keys: keys.map((key) => Number(key.trim())),
      sequence: order,
      steps: data.steps,
    });
    if (mode === "encrypt") {
      setEncryption(
        { plaintext: text, ciphertext: data.result, key_count: keys.length, sequence: order, receipt: data.receipt },
        order,
      );
    }
  } catch {
    if (myRevision === revision) {
      showError("Could not reach the cipher server. Check that python3 app.py is running.");
    }
  }
}

function showError(text) {
  error.textContent = text;
  lastResult = "";
  resultSummary.textContent = "";
  showWorking(null);
}

// ---------------- TABS ----------------
const tabs = document.querySelectorAll(".tab");

tabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    tabs.forEach((other) => {
      other.classList.toggle("active", other === tab);
      other.setAttribute("aria-selected", other === tab);
      document.getElementById(other.dataset.tab).hidden = other !== tab;
    });
    scrollTableToCurrent();
  });
});

// ---------------- WORKING: result, tracker, key alphabets, step table ----------------
const tracker = document.querySelector("#tracker");
const alphabetStrips = document.querySelector("#alphabet-strips");
const stepsBody = document.querySelector("#steps-body");
const stepInfo = document.querySelector("#step-info");
const stepPrev = document.querySelector("#step-prev");
const stepNext = document.querySelector("#step-next");

let run = null;        // the last encrypt/decrypt
let current = 0;       // which letter is selected
let letterSpots = [];  // where each letter sits in the message (spaces don't count)
let highlightLines = []; // the result box and the two tracker lines, one box per character
let tableRows = [];    // tableRows[i] = the table row for letter i
let lit = [];          // whatever is highlighted right now

// Which key number (1, 2, 3...) a step used, based on the sequence
function keyNumberFor(step) {
  return run.sequence[(step.number - 1) % run.sequence.length];
}

function lettersInBoxes(text, className) {
  const line = makeElement("span", className);
  for (const character of text) line.append(makeElement("span", "char", character));
  return line;
}

function showWorking(newRun) {
  run = newRun && newRun.steps.length ? newRun : null;
  current = 0;
  lit = [];
  buildResultAndTracker(newRun);
  buildTable();
  drawCurrent();
}

function buildResultAndTracker(newRun) {
  resultBox.replaceChildren();
  tracker.replaceChildren();
  letterSpots = [];
  highlightLines = [];

  if (!newRun) {
    resultBox.append(makeElement("span", "placeholder", "Your result will appear here"));
    return;
  }

  // The big result box
  const resultLine = lettersInBoxes(newRun.output, "result-text");
  resultBox.append(resultLine);
  highlightLines.push(resultLine);
  if (!run) return;

  // Tracker: the message and the result on two lines
  const encrypting = run.operation === "encrypt";
  const lines = [
    [encrypting ? "Plaintext" : "Ciphertext", run.input],
    [encrypting ? "Ciphertext" : "Plaintext", run.output],
  ];
  for (const [label, text] of lines) {
    const row = makeElement("div", "tracker-row");
    const line = lettersInBoxes(text, "tracker-text");
    row.append(makeElement("span", "tracker-label", label), line);
    tracker.append(row);
    highlightLines.push(line);
  }

  // Only A-Z letters get a step, so remember where they are
  [...run.input].forEach((character, index) => {
    if (/[A-Za-z]/.test(character)) letterSpots.push(index);
  });
}

// Step table: one row per letter (Letter #, Input, Key, Calculation, Output)
function buildTable() {
  const rows = document.createDocumentFragment();
  tableRows = [];

  if (!run) {
    const row = document.createElement("tr");
    const cell = row.insertCell();
    cell.colSpan = 5;
    cell.className = "table-note";
    cell.textContent = "Type a message to see each step.";
    rows.append(row);
  } else {
    run.steps.forEach((step, index) => {
      const row = document.createElement("tr");
      row.dataset.step = index;
      row.insertCell().textContent = step.number;
      row.insertCell().textContent = step.input;
      // Key column: the shift, plus which key in the sequence it came from
      const keyCell = row.insertCell();
      keyCell.append(step.key, makeElement("span", "key-tag", "C" + keyNumberFor(step)));
      row.insertCell().textContent = step.formula;
      row.insertCell().textContent = step.output;
      rows.append(row);
      tableRows.push(row);
    });
  }

  stepsBody.replaceChildren(rows);
  stepsBody.closest(".table-scroll").scrollTop = 0;
}

function drawCurrent() {
  drawAlphabets();
  lit.forEach((element) => element.classList.remove("on"));
  lit = [];

  if (!run) {
    stepInfo.textContent = "";
    stepPrev.disabled = true;
    stepNext.disabled = true;
    drawSequence();
    return;
  }

  const step = run.steps[current];
  const keyNumber = keyNumberFor(step);

  // Highlight the letter in the result box, both tracker lines, and its table column
  lit = [
    ...highlightLines.map((line) => line.children[letterSpots[current]]),
    tableRows[current],
  ].filter(Boolean);
  lit.forEach((element) => element.classList.add("on"));

  // Highlight where we are in the sequence too
  drawSequence(sequenceName(run.sequence) === sequenceName(sequence) ? (step.number - 1) % run.sequence.length : -1);

  stepInfo.textContent = `Letter ${step.number} of ${run.steps.length}: ${step.input} → ${step.output} ` +
    `using C${keyNumber} (k=${step.key})`;
  stepPrev.disabled = current === 0;
  stepNext.disabled = current === run.steps.length - 1;
}

function makeAlphabetRow(name, letters, rowClass, column, highlight) {
  const row = makeElement("div", rowClass);
  row.append(makeElement("span", "alphabet-name", name));
  for (let i = 0; i < 26; i++) {
    row.append(makeElement("span", i === column ? "alphabet-cell " + highlight : "alphabet-cell", letters[i]));
  }
  return row;
}

function drawAlphabets() {
  alphabetStrips.replaceChildren();
  if (!run) return;

  const step = run.steps[current];
  // The plain letter decides the column. Encrypt: it's the input. Decrypt: it's the output.
  const plainLetter = run.operation === "encrypt" ? step.input : step.output;
  const column = ALPHABET.indexOf(plainLetter.toUpperCase());
  const activeKey = keyNumberFor(step) - 1;

  alphabetStrips.append(makeAlphabetRow("Plain", ALPHABET, "alphabet-row plain", column, "lit"));
  run.keys.forEach((key, index) => {
    const isActive = index === activeKey;
    alphabetStrips.append(makeAlphabetRow(
      `C${index + 1} (k=${key})`,
      shiftedAlphabet(key),
      isActive ? "alphabet-row active" : "alphabet-row",
      column,
      isActive ? "lit" : "column",
    ));
  });
}

// Keep the highlighted row visible when the table is taller than its box
function scrollTableToCurrent() {
  const row = tableRows[current];
  const box = stepsBody.closest(".table-scroll");
  if (!row || box.closest("[hidden]")) return;
  box.scrollTop = row.offsetTop - box.clientHeight / 2 + row.offsetHeight / 2;
}

function goTo(index) {
  if (!run) return;
  current = Math.max(0, Math.min(index, run.steps.length - 1));
  drawCurrent();
  scrollTableToCurrent();
}

stepPrev.addEventListener("click", () => goTo(current - 1));
stepNext.addEventListener("click", () => goTo(current + 1));

// Clicking a row in the table jumps to that letter
stepsBody.addEventListener("click", (event) => {
  const row = event.target.closest("tr[data-step]");
  if (row) goTo(Number(row.dataset.step));
});

// Arrow keys work too, unless you're typing in a box
document.addEventListener("keydown", (event) => {
  if (event.target.matches("input, textarea")) return;
  if (event.key === "ArrowRight") goTo(current + 1);
  if (event.key === "ArrowLeft") goTo(current - 1);
});

// ---------------- START ----------------
[3, 7, 12].forEach(addKeyRow);
relabelKeys();
drawSequence();
showWorking(null);
runCipher();
