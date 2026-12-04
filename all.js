/*
  ALL.JS — Local AI Privacy Firewall (v2.0)
  ------------------------------------------
  LAYERS:
    Layer 1: Algorithmic checks    -> Luhn (cards), Verhoeff (Aadhaar), Entropy (secrets), Regex
    Layer 2: Keyword Context       -> rule-based (legal, code, financial, HR) — fast, always on
    Layer 3: Perplexity/Burstiness -> flags "pasted document" style text
    Layer 4: Local SLM             -> real in-browser neural model (transformers.js), on-demand
    Layer 5: Cloud LLM (opt-in)    -> your own API key, only called when you click the button
    Layer 6: Risk Fusion Engine    -> combines whichever of the above have run into one result

  PRIVACY NOTE: Layers 1-4 never send text anywhere. Layer 4's model file
  itself downloads once from a public CDN on first use (no user text in
  that request) and is cached locally afterward. Layer 5 only runs if you
  explicitly click "Analyze with AI (cloud)" after adding your own key.
*/

// =================================================================
// LAYER 1a — LUHN ALGORITHM (credit card validation)
// =================================================================
function luhnCheck(digitsOnly) {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let digit = parseInt(digitsOnly[i], 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function findCreditCards(text) {
  const matches = [];
  const candidateRegex = /\b(?:\d[ -]?){13,19}\b/g;
  let m;
  while ((m = candidateRegex.exec(text)) !== null) {
    const raw = m[0];
    const digitsOnly = raw.replace(/[ -]/g, "");
    if (digitsOnly.length >= 13 && digitsOnly.length <= 19 && luhnCheck(digitsOnly)) {
      matches.push({ type: "credit_card", text: raw, start: m.index, end: m.index + raw.length });
    }
  }
  return matches;
}

// =================================================================
// LAYER 1b — VERHOEFF ALGORITHM (Aadhaar number checksum)
// =================================================================
const d_table = [
  [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
  [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
  [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
  [9,8,7,6,5,4,3,2,1,0]
];
const p_table = [
  [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
  [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
  [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]
];

function verhoeffCheck(numStr) {
  let c = 0;
  const digits = numStr.split("").reverse().map(Number);
  for (let i = 0; i < digits.length; i++) {
    c = d_table[c][p_table[i % 8][digits[i]]];
  }
  return c === 0;
}

function findAadhaarNumbers(text) {
  const matches = [];
  const candidateRegex = /\b\d{4}\s?\d{4}\s?\d{4}\b/g;
  let m;
  while ((m = candidateRegex.exec(text)) !== null) {
    const raw = m[0];
    const digitsOnly = raw.replace(/\s/g, "");
    if (digitsOnly.length === 12 && verhoeffCheck(digitsOnly)) {
      matches.push({ type: "aadhaar_number", text: raw, start: m.index, end: m.index + raw.length });
    }
  }
  return matches;
}

// =================================================================
// LAYER 1c — SHANNON ENTROPY (catches API keys / secrets / passwords)
// =================================================================
function shannonEntropy(str) {
  const len = str.length;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let entropy = 0;
  for (const ch in freq) {
    const p = freq[ch] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function findHighEntropySecrets(text) {
  const matches = [];
  const candidateRegex = /[A-Za-z0-9_\-\/+=]{16,}/g;
  let m;
  while ((m = candidateRegex.exec(text)) !== null) {
    const chunk = m[0];
    if (shannonEntropy(chunk) > 4.3) {
      matches.push({ type: "possible_secret_key", text: chunk, start: m.index, end: m.index + chunk.length });
    }
  }
  return matches;
}

// =================================================================
// LAYER 1d — REGEX PATTERNS
// =================================================================
function looksLikeRoundStatistic(digitsOnly) {
  // Real phone numbers essentially never end in 4+ zeros or repeat the
  // same digit block 3+ times in a row (both are hallmarks of made-up
  // round numbers or population/statistic figures, not phone numbers).
  if (/0{4,}$/.test(digitsOnly)) return true;
  if (/(\d)\1{4,}/.test(digitsOnly)) return true; // same digit repeated 5+ times
  return false;
}

function findRegexMatches(text) {
  const matches = [];
  const patterns = [
    { type: "email", regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
    { type: "phone_number", regex: /\b(?:\+?\d{1,3}[-.\s]?)?\d{10}\b/g },
    { type: "api_key", regex: /\b(sk|pk|AKIA|ghp|xox[baprs])[A-Za-z0-9_\-]{10,}\b/g }
  ];
  for (const { type, regex } of patterns) {
    let m;
    while ((m = regex.exec(text)) !== null) {
      if (type === "phone_number" && looksLikeRoundStatistic(m[0].replace(/\D/g, ""))) {
        continue; // skip likely-statistic numbers, e.g. "1400000000 people"
      }
      matches.push({ type, text: m[0], start: m.index, end: m.index + m[0].length });
    }
  }
  return matches;
}

// =================================================================
// LAYER 2 — LOCAL KEYWORD CONTEXT CLASSIFIER (rule-based, always on)
// =================================================================
const CONTEXT_KEYWORDS = {
  legal_document: ["pursuant", "hereunder", "indemnify", "hold harmless", "shall", "liability", "clause", "agreement", "contractor", "whereas", "governing law", "breach"],
  source_code: ["function", "const", "import", "class ", "def ", "return", "SELECT * FROM", "api_key", "console.log", "public static", "#include"],
  financial_data: ["invoice", "balance sheet", "revenue", "profit margin", "account number", "routing number", "quarterly earnings", "tax id"],
  hr_personal: ["performance review", "salary", "disciplinary", "termination", "employee id", "date of birth", "medical leave", "background check"]
};

function classifyContext(text) {
  const lowerText = text.toLowerCase();
  const scores = {};
  for (const [category, keywords] of Object.entries(CONTEXT_KEYWORDS)) {
    let hits = 0;
    for (const kw of keywords) {
      if (lowerText.includes(kw.toLowerCase())) hits++;
    }
    if (hits > 0) scores[category] = hits;
  }
  const sorted = Object.entries(scores).sort((a, b) => b[1] - a[1]);
  if (sorted.length > 0 && sorted[0][1] >= 2) {
    return { category: sorted[0][0], hits: sorted[0][1] };
  }
  return null;
}

// =================================================================
// LAYER 3 — PERPLEXITY / BURSTINESS SCORING
// =================================================================
function computeBurstiness(text) {
  const words = text.trim().split(/\s+/).filter(w => w.length > 0);
  if (words.length < 5) return 0;

  const avgWordLen = words.reduce((a, w) => a + w.length, 0) / words.length;

  const sentences = text.split(/[.!?]\s+/).filter(s => s.trim().length > 0);
  let sentenceVarianceScore = 0;
  if (sentences.length >= 2) {
    const lengths = sentences.map(s => s.trim().split(/\s+/).length);
    const mean = lengths.reduce((a, b) => a + b, 0) / lengths.length;
    const variance = lengths.reduce((a, b) => a + (b - mean) ** 2, 0) / lengths.length;
    const stdDev = Math.sqrt(variance);
    const burstiness = mean > 0 ? stdDev / mean : 0;
    if (burstiness > 0.6) sentenceVarianceScore = 0.5;
  }

  const commaCount = (text.match(/,/g) || []).length;
  const commaDensity = commaCount / words.length;

  let score = 0;
  if (avgWordLen > 5.3) score += 0.4;
  if (commaDensity > 0.08) score += 0.3;
  score += sentenceVarianceScore * 0.3;

  return Math.min(1, score);
}

// =================================================================
// LAYER 4 — LOCAL SLM (real in-browser neural model via transformers.js)
// Loaded lazily (only when the user clicks "Deep Scan") so normal typing
// stays instant. If it fails to load for any reason, everything else
// keeps working — this layer never blocks the rest of the extension.
// =================================================================
let slmClassifier = null;
let slmLoading = false;
let lastSlmError = null;

function showDebugPanel(message) {
  const existing = document.getElementById("sentinel-debug");
  if (existing) existing.remove();
  const panel = document.createElement("div");
  panel.id = "sentinel-debug";
  panel.innerHTML = `
    <div style="font-weight:700; margin-bottom:6px;">Deep Scan failed — debug info:</div>
    <div style="font-family: monospace; font-size: 11px; white-space: pre-wrap; word-break: break-all;">${message}</div>
    <button id="sentinel-debug-close" style="margin-top:8px;">Close</button>
  `;
  document.body.appendChild(panel);
  document.getElementById("sentinel-debug-close").onclick = () => panel.remove();
}

const SLM_LABELS = [
  "legal or contractual document",
  "confidential proprietary source code",
  "financial or business-sensitive data",
  "personal or HR-related information",
  "general casual conversation"
];

async function loadSLM() {
  if (slmClassifier) return slmClassifier;
  slmLoading = true;
  try {
    // transformers.min.js must be present in the extension folder (see README).
    const { pipeline } = await import(chrome.runtime.getURL("transformers.min.js"));
    slmClassifier = await pipeline("zero-shot-classification", "Xenova/nli-deberta-v3-xsmall");
    return slmClassifier;
  } catch (err) {
    lastSlmError = (err && err.message) ? err.message : String(err);
    console.warn("SentinelAI: local SLM failed to load — falling back to rule-based layers only.", err);
    return null;
  } finally {
    slmLoading = false;
  }
}

async function classifyWithSLM(text) {
  const classifier = await loadSLM();
  if (!classifier) return null;
  try {
    const result = await classifier(text, SLM_LABELS);
    return { label: result.labels[0], score: result.scores[0] };
  } catch (err) {
    console.warn("SentinelAI: SLM inference failed.", err);
    return null;
  }
}

// =================================================================
// LAYER 5 — OPTIONAL CLOUD LLM (only runs if user has saved a key AND clicks the button)
// =================================================================
async function classifyWithCloud(text) {
  const { provider, apikey } = await chrome.storage.local.get(["provider", "apikey"]);
  if (!apikey) return { error: "No API key saved. Add one in the extension popup first." };

  const prompt = `Assess whether the following text contains sensitive or confidential information (personal data, credentials, proprietary business/legal/financial content). Reply with ONLY a JSON object: {"sensitive": true/false, "reason": "short explanation"}.\n\nText:\n${text}`;

  try {
    if (provider === "openai") {
      const res = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${apikey}`
        },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          messages: [{ role: "user", content: prompt }],
          temperature: 0
        })
      });
      const data = await res.json();
      if (data.error) return { error: data.error.message };
      const raw = data.choices[0].message.content;
      return JSON.parse(raw.match(/\{[\s\S]*\}/)[0]);
    } else {
      const res = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apikey,
          "anthropic-version": "2023-06-01",
          "anthropic-dangerous-direct-browser-access": "true"
        },
        body: JSON.stringify({
          model: "claude-sonnet-4-6",
          max_tokens: 200,
          messages: [{ role: "user", content: prompt }]
        })
      });
      const data = await res.json();
      if (data.error) return { error: data.error.message };
      const raw = data.content[0].text;
      return JSON.parse(raw.match(/\{[\s\S]*\}/)[0]);
    }
  } catch (err) {
    return { error: err.message };
  }
}

// =================================================================
// LAYER 6 — RISK FUSION ENGINE
// =================================================================
const SEVERITY_WEIGHTS = {
  credit_card: 40, aadhaar_number: 35, possible_secret_key: 30,
  api_key: 30, email: 10, phone_number: 10
};
const CONTEXT_WEIGHTS = {
  legal_document: 20, source_code: 20, financial_data: 25, hr_personal: 25
};
const SLM_LABEL_WEIGHTS = {
  "legal or contractual document": 20,
  "confidential proprietary source code": 20,
  "financial or business-sensitive data": 25,
  "personal or HR-related information": 25,
  "general casual conversation": 0
};
const REWRITE_PHRASES = {
  credit_card: "my card number", aadhaar_number: "my ID number",
  possible_secret_key: "a secret key", api_key: "an API key",
  email: "my email", phone_number: "my phone number"
};

function detectSensitive(text) {
  let all = [
    ...findCreditCards(text), ...findAadhaarNumbers(text),
    ...findHighEntropySecrets(text), ...findRegexMatches(text)
  ];
  all.sort((a, b) => a.start - b.start);
  const merged = [];
  for (const match of all) {
    const last = merged[merged.length - 1];
    if (last && match.start < last.end) continue;
    merged.push(match);
  }
  return merged;
}

function calculateRisk(text, matches, slmResult = null, cloudResult = null) {
  let score = 0;
  for (const m of matches) score += SEVERITY_WEIGHTS[m.type] || 10;

  const context = classifyContext(text);
  if (context) score += CONTEXT_WEIGHTS[context.category] || 15;

  const burstScore = computeBurstiness(text);
  score += burstScore * 20;

  if (slmResult && slmResult.score > 0.5) {
    score += (SLM_LABEL_WEIGHTS[slmResult.label] || 0) * slmResult.score;
  }

  if (cloudResult && cloudResult.sensitive) {
    score = Math.max(score, 65); // cloud flag pushes to at least Medium-High
  }

  score = Math.min(100, Math.round(score));
  let level = "Low";
  if (score >= 60) level = "High";
  else if (score >= 25) level = "Medium";

  return { score, level, burstiness: burstScore, context, slmResult, cloudResult };
}

function redactText(text, matches, mode = "redact") {
  let result = text;
  const sorted = [...matches].sort((a, b) => b.start - a.start);
  for (const match of sorted) {
    const replacement = mode === "rewrite"
      ? (REWRITE_PHRASES[match.type] || "[REDACTED]")
      : "[REDACTED]";
    result = result.slice(0, match.start) + replacement + result.slice(match.end);
  }
  return result;
}

/* =================================================================
   CONTENT SCRIPT — watches text boxes, shows banner, wires up buttons
   ================================================================= */

let debounceTimer = null;
let activeMatches = [];
let activeText = "";
let activeElement = null;

function getElementText(el) {
  return el.isContentEditable ? el.innerText : el.value;
}
function setElementText(el, newText) {
  if (el.isContentEditable) el.innerText = newText; else el.value = newText;
  el.dispatchEvent(new Event("input", { bubbles: true }));
}
function removeBanner() {
  const existing = document.getElementById("sentinel-banner");
  if (existing) existing.remove();
}

function renderBanner(risk) {
  removeBanner();
  const types = [...new Set(activeMatches.map(m => m.type.replace(/_/g, " ")))];
  const levelClass = risk.level.toLowerCase();

  let detailText = types.length ? types.join(", ") : "";
  if (risk.context) {
    detailText += (detailText ? " • " : "") + `looks like ${risk.context.category.replace(/_/g, " ")}`;
  }
  if (risk.slmResult && risk.slmResult.score > 0.5) {
    detailText += (detailText ? " • " : "") + `AI: ${risk.slmResult.label} (${Math.round(risk.slmResult.score * 100)}%)`;
  }
  if (risk.cloudResult) {
    if (risk.cloudResult.error) detailText += ` • Cloud error: ${risk.cloudResult.error}`;
    else detailText += (detailText ? " • " : "") + `Cloud: ${risk.cloudResult.reason}`;
  }
  if (!detailText) detailText = "elevated risk text pattern";

  const banner = document.createElement("div");
  banner.id = "sentinel-banner";
  banner.innerHTML = `
    <div class="sentinel-title">
      <span class="sentinel-badge sentinel-${levelClass}">${risk.level} risk (${risk.score}/100)</span>
    </div>
    <div class="sentinel-detail">Detected: ${detailText}</div>
    <div class="sentinel-buttons">
      <button id="sentinel-redact">Redact</button>
      <button id="sentinel-rewrite">Rewrite naturally</button>
      <button id="sentinel-deepscan">${slmLoading ? "Loading AI model..." : "Deep Scan (local AI)"}</button>
      <button id="sentinel-cloud">Analyze with AI (cloud)</button>
      <button id="sentinel-ignore">Send anyway</button>
    </div>
  `;
  document.body.appendChild(banner);

  document.getElementById("sentinel-redact").onclick = () => {
    setElementText(activeElement, redactText(activeText, activeMatches, "redact"));
    removeBanner();
  };
  document.getElementById("sentinel-rewrite").onclick = () => {
    setElementText(activeElement, redactText(activeText, activeMatches, "rewrite"));
    removeBanner();
  };
  document.getElementById("sentinel-deepscan").onclick = async () => {
    const btn = document.getElementById("sentinel-deepscan");
    btn.textContent = "Analyzing locally...";
    btn.disabled = true;
    try {
      const slmResult = await classifyWithSLM(activeText);
      if (!slmResult) {
        btn.textContent = "SLM error";
        alert("DEEP SCAN ERROR:\n\n" + (lastSlmError || "Unknown error - model returned null with no error captured."));
        return;
      }
      const updatedRisk = calculateRisk(activeText, activeMatches, slmResult, null);
      renderBanner(updatedRisk);
    } catch (err) {
      btn.textContent = "SLM error";
      alert("DEEP SCAN ERROR:\n\n" + (err.message || String(err)));
    }
  };
  document.getElementById("sentinel-cloud").onclick = async () => {
    const btn = document.getElementById("sentinel-cloud");
    btn.textContent = "Asking cloud AI...";
    btn.disabled = true;
    const cloudResult = await classifyWithCloud(activeText);
    const updatedRisk = calculateRisk(activeText, activeMatches, risk.slmResult, cloudResult);
    renderBanner(updatedRisk);
  };
  document.getElementById("sentinel-ignore").onclick = () => removeBanner();
}

function runCheck(el) {
  const text = getElementText(el);
  if (!text || text.length < 6) { removeBanner(); return; }

  const matches = detectSensitive(text);
  const risk = calculateRisk(text, matches);

  if (matches.length > 0 || risk.score >= 25) {
    activeMatches = matches;
    activeText = text;
    activeElement = el;
    renderBanner(risk);
  } else {
    removeBanner();
  }
}

function onTextInput(e) {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => runCheck(e.target), 500);
}

function onPaste(e) {
  const el = e.target;
  const pastedText = (e.clipboardData || window.clipboardData)?.getData("text") || "";
  if (pastedText) {
    const matches = detectSensitive(pastedText);
    const risk = calculateRisk(pastedText, matches);
    if (matches.length > 0 || risk.score >= 25) {
      activeMatches = matches;
      activeText = pastedText;
      activeElement = el;
      renderBanner(risk);
    }
  }
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => runCheck(el), 400);
}

function attachListeners(root = document) {
  const selector = 'textarea, input[type="text"], [contenteditable="true"]';
  root.querySelectorAll(selector).forEach(el => {
    if (el.dataset.sentinelAttached) return;
    el.dataset.sentinelAttached = "true";
    el.addEventListener("input", onTextInput);
    el.addEventListener("paste", onPaste);
  });
}

attachListeners();
const observer = new MutationObserver(() => attachListeners());
observer.observe(document.body, { childList: true, subtree: true });

const sentinelStyle = document.createElement("style");
sentinelStyle.textContent = `
#sentinel-banner {
  position: fixed; top: 16px; right: 16px; z-index: 999999;
  background: #1f2f7a; color: white; padding: 12px 16px; border-radius: 8px;
  font-family: -apple-system, "Segoe UI", Arial, sans-serif; font-size: 13px;
  box-shadow: 0 4px 14px rgba(0,0,0,0.25); max-width: 340px;
}
#sentinel-banner .sentinel-title { margin-bottom: 6px; }
#sentinel-banner .sentinel-badge { display: inline-block; padding: 3px 8px; border-radius: 5px; font-weight: 700; font-size: 12px; }
#sentinel-banner .sentinel-low { background: #2e7d32; }
#sentinel-banner .sentinel-medium { background: #e6a700; color: #1f1f1f; }
#sentinel-banner .sentinel-high { background: #c62828; }
#sentinel-banner .sentinel-detail { font-size: 12px; opacity: 0.9; margin-bottom: 8px; }
#sentinel-banner .sentinel-buttons { display: flex; gap: 6px; flex-wrap: wrap; }
#sentinel-banner button { background: white; color: #1f2f7a; border: none; padding: 6px 10px; border-radius: 5px; font-size: 12px; font-weight: 600; cursor: pointer; }
#sentinel-banner button:hover { background: #e6e9f5; }
#sentinel-banner button:disabled { opacity: 0.6; cursor: default; }
#sentinel-debug {
  position: fixed; top: 16px; left: 16px; z-index: 999999;
  background: #c62828; color: white; padding: 14px 16px; border-radius: 8px;
  font-family: -apple-system, "Segoe UI", Arial, sans-serif; font-size: 12px;
  box-shadow: 0 4px 14px rgba(0,0,0,0.3); max-width: 420px;
}
#sentinel-debug button {
  background: white; color: #c62828; border: none; padding: 5px 10px;
  border-radius: 5px; font-size: 11px; font-weight: 700; cursor: pointer;
}
`;
document.head.appendChild(sentinelStyle);

console.log("SentinelAI: content script loaded (v2.0 - local SLM + optional cloud layer)");
