/**
 * CipherForge UI Controller — Zero-knowledge evaluation, HIBP k-anonymity,
 * CSPRNG generator, theme toggle, and anonymized history actions.
 */
(function () {
  "use strict";

  // ── Theme toggle (applies immediately) ───────────────────────────────────
  const themeBtn = document.getElementById("themeToggle");
  const themeIcon = document.getElementById("themeIcon");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const html = document.documentElement;
      const next = html.getAttribute("data-theme") === "light" ? "dark" : "light";
      html.setAttribute("data-theme", next);
      if (themeIcon) themeIcon.textContent = next === "light" ? "☾" : "☀";
    });
  }

  // ── Clear History button on /history ─────────────────────────────────────
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener("click", async () => {
      const res = await fetch("/api/history/clear", { method: "POST" });
      if (res.ok) window.location.reload();
    });
  }

  // ── Checker page logic ───────────────────────────────────────────────────
  const pwdInput = document.getElementById("passwordInput");
  if (!pwdInput) return;

  const grid = document.querySelector(".checker-grid");
  const showSuggestions = grid ? grid.dataset.showSuggestions === "true" : true;

  let evalMode = "local"; // "local" | "server"
  let lastResult = null;
  let apiDebounce = null;

  const modeLocalBtn = document.getElementById("modeLocal");
  const modeServerBtn = document.getElementById("modeServer");
  const toggleVisBtn = document.getElementById("toggleVisibility");
  const clearBtn = document.getElementById("clearInput");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const ctxName = document.getElementById("ctxName");
  const ctxEmail = document.getElementById("ctxEmail");
  const ctxYear = document.getElementById("ctxYear");

  const badge = document.getElementById("strengthBadge");
  const scoreVal = document.getElementById("scoreValue");
  const entropyVal = document.getElementById("entropyValue");
  const meterTrack = document.getElementById("meterTrack");
  const meterFill = document.getElementById("meterFill");
  const noteEl = document.getElementById("validationNote");

  const sigLength = document.getElementById("sigLength");
  const valLength = document.getElementById("valLength");
  const sigUpper = document.getElementById("sigUpper");
  const sigLower = document.getElementById("sigLower");
  const sigDigit = document.getElementById("sigDigit");
  const sigSymbol = document.getElementById("sigSymbol");
  const sigCommon = document.getElementById("sigCommon");
  const valCommon = document.getElementById("valCommon");

  const patternsSection = document.getElementById("patternsSection");
  const patternsList = document.getElementById("patternsList");
  const suggestionsSection = document.getElementById("suggestionsSection");
  const suggestionsList = document.getElementById("suggestionsList");
  const crackList = document.getElementById("crackList");
  const policyList = document.getElementById("policyList");

  const checkBreachBtn = document.getElementById("checkBreachBtn");
  const breachResult = document.getElementById("breachResult");
  const saveMetaBtn = document.getElementById("saveMetaBtn");

  function getPersonalInfo() {
    return [ctxName?.value, ctxEmail?.value, ctxYear?.value].filter((v) => v && v.trim().length > 0);
  }

  function setSignal(el, state) {
    if (!el) return;
    el.classList.remove("pass", "fail");
    if (state === "pass") el.classList.add("pass");
    else if (state === "fail") el.classList.add("fail");
  }

  function clearChildren(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function renderResult(res) {
    lastResult = res;
    if (!res || res.empty) {
      badge.textContent = "Empty";
      badge.className = "badge badge-empty";
      scoreVal.textContent = "0";
      entropyVal.textContent = "0.0";
      meterFill.style.width = "0%";
      meterFill.className = "meter-fill";
      meterTrack.setAttribute("aria-valuenow", "0");
      valLength.textContent = "0";
      [sigLength, sigUpper, sigLower, sigDigit, sigSymbol, sigCommon].forEach((el) => setSignal(el, "idle"));
      valCommon.textContent = "Common Blocklist";
      patternsSection.classList.add("hidden");
      clearChildren(patternsList);
      breachResult.classList.add("hidden");
      noteEl.textContent = "Enter a password above. Nothing leaves your device in Local-Only mode.";
      return;
    }

    const level = res.strength_level || "Weak";
    const lvlClass = level.toLowerCase();
    badge.textContent = level;
    badge.className = "badge badge-" + lvlClass;
    scoreVal.textContent = String(res.score);
    entropyVal.textContent = Number(res.effective_entropy_bits || 0).toFixed(1);
    meterFill.style.width = res.score + "%";
    meterFill.className = "meter-fill " + lvlClass;
    meterTrack.setAttribute("aria-valuenow", String(res.score));

    noteEl.textContent = evalMode === "local"
      ? "Analyzed 100% locally in your browser (zero network requests)."
      : "Analyzed via Python Hybrid API (zxcvbn + SQLite blocklist, never logged or stored).";

    valLength.textContent = String(res.length);
    setSignal(sigLength, res.length >= 12 ? "pass" : (res.length >= 8 ? "idle" : "fail"));
    setSignal(sigUpper, res.has_uppercase ? "pass" : "idle");
    setSignal(sigLower, res.has_lowercase ? "pass" : "idle");
    setSignal(sigDigit, res.has_number ? "pass" : "idle");
    setSignal(sigSymbol, res.has_special_char ? "pass" : "idle");
    setSignal(sigCommon, res.is_common ? "fail" : "pass");
    valCommon.textContent = res.is_common ? "Blocklist Match!" : "Not in Blocklist";

    // Patterns
    clearChildren(patternsList);
    if (res.patterns && res.patterns.length) {
      patternsSection.classList.remove("hidden");
      res.patterns.forEach((p) => {
        const li = document.createElement("li");
        li.className = "issue-item sev-" + (p.severity || "medium");
        const strong = document.createElement("strong");
        strong.textContent = p.label;
        const span = document.createElement("span");
        span.textContent = p.detail;
        li.appendChild(strong);
        li.appendChild(span);
        patternsList.appendChild(li);
      });
    } else {
      patternsSection.classList.add("hidden");
    }

    // Suggestions
    if (showSuggestions) {
      clearChildren(suggestionsList);
      (res.suggestions || []).forEach((s) => {
        const li = document.createElement("li");
        li.className = "sug-item sug-" + (s.priority || "info");
        const strong = document.createElement("strong");
        strong.textContent = s.title;
        const span = document.createElement("span");
        span.textContent = s.action;
        li.appendChild(strong);
        li.appendChild(span);
        suggestionsList.appendChild(li);
      });
      suggestionsSection.classList.remove("hidden");
    }

    // Crack times
    if (crackList && res.crack_times) {
      clearChildren(crackList);
      res.crack_times.forEach((row) => {
        const div = document.createElement("div");
        div.className = "crack-row";
        const lbl = document.createElement("span");
        lbl.textContent = row.scenario + " (" + row.rate + ")";
        const val = document.createElement("strong");
        val.textContent = row.time;
        div.appendChild(lbl);
        div.appendChild(val);
        crackList.appendChild(div);
      });
    }

    // Policy Matrix
    if (policyList && res.policies) {
      clearChildren(policyList);
      res.policies.forEach((pol) => {
        const div = document.createElement("div");
        div.className = "policy-row";
        const lbl = document.createElement("span");
        lbl.textContent = pol.standard;
        const pill = document.createElement("span");
        pill.className = "pill " + (pol.passed ? "pill-pass" : "pill-fail");
        pill.textContent = pol.passed ? "Pass" : "Fail";
        div.appendChild(lbl);
        div.appendChild(pill);
        policyList.appendChild(div);
      });
    }
  }

  function runEvaluation(immediate = false) {
    const pwd = pwdInput.value;
    const pinfo = getPersonalInfo();
    if (!pwd || evalMode === "local") {
      renderResult(window.CipherForgeEngine.analyzeLocal(pwd, pinfo));
      return;
    }
    clearTimeout(apiDebounce);
    const executeServerCheck = async () => {
      try {
        const resp = await fetch("/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: pwd, personal_info: pinfo })
        });
        if (resp.ok) renderResult(await resp.json());
      } catch {
        renderResult(window.CipherForgeEngine.analyzeLocal(pwd, pinfo));
      }
    };
    if (immediate) {
      executeServerCheck();
    } else {
      apiDebounce = setTimeout(executeServerCheck, 180);
    }
  }

  pwdInput.addEventListener("input", () => {
    breachResult.classList.add("hidden");
    runEvaluation();
  });
  [ctxName, ctxEmail, ctxYear].forEach((el) => el?.addEventListener("input", () => runEvaluation(false)));

  modeLocalBtn?.addEventListener("click", () => {
    evalMode = "local";
    modeLocalBtn.classList.add("active");
    modeServerBtn.classList.remove("active");
    runEvaluation();
  });

  modeServerBtn?.addEventListener("click", () => {
    evalMode = "server";
    modeServerBtn.classList.add("active");
    modeLocalBtn.classList.remove("active");
    runEvaluation();
  });

  toggleVisBtn?.addEventListener("click", () => {
    const showing = pwdInput.type === "text";
    pwdInput.type = showing ? "password" : "text";
    toggleVisBtn.textContent = showing ? "Show" : "Hide";
    toggleVisBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
  });

  clearBtn?.addEventListener("click", () => {
    pwdInput.value = "";
    pwdInput.focus();
    runEvaluation();
  });

  function triggerManualAnalyze() {
    if (!pwdInput.value) {
      runEvaluation(true);
      noteEl.textContent = "Please enter a password first, then click Analyze Password.";
      pwdInput.focus();
      return;
    }
    breachResult.classList.add("hidden");
    runEvaluation(true);
    meterTrack?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  analyzeBtn?.addEventListener("click", triggerManualAnalyze);
  pwdInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      triggerManualAnalyze();
    }
  });

  // Sample buttons
  document.querySelectorAll(".sample-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      pwdInput.value = btn.dataset.sample || "";
      if (btn.dataset.sample === "Rahul@1998" && ctxName && !ctxName.value) {
        ctxName.value = "rahul";
        if (ctxYear) ctxYear.value = "1998";
      }
      runEvaluation();
    });
  });

  // Save anonymous metadata ONLY (never password)
  saveMetaBtn?.addEventListener("click", async () => {
    if (!lastResult || lastResult.empty) {
      noteEl.textContent = "Enter a password first before saving anonymous metrics.";
      return;
    }
    const payload = {
      password_length: lastResult.length,
      has_uppercase: lastResult.has_uppercase,
      has_lowercase: lastResult.has_lowercase,
      has_number: lastResult.has_number,
      has_special_char: lastResult.has_special_char,
      is_common: lastResult.is_common,
      has_pattern: lastResult.has_pattern,
      score: lastResult.score,
      entropy_bits: lastResult.effective_entropy_bits,
      strength_level: lastResult.strength_level
    };
    const resp = await fetch("/api/history/metadata", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (resp.ok) {
      saveMetaBtn.textContent = "Saved!";
      setTimeout(() => { saveMetaBtn.textContent = "Save Anonymous Stats"; }, 1800);
    }
  });

  // Optional HIBP k-Anonymity check (sends only first 5 chars of SHA-1)
  async function sha1Hex(text) {
    const data = new TextEncoder().encode(text);
    const hashBuf = await crypto.subtle.digest("SHA-1", data);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase();
  }

  checkBreachBtn?.addEventListener("click", async () => {
    const pwd = pwdInput.value;
    if (!pwd) {
      breachResult.className = "breach-box";
      breachResult.textContent = "Enter a password first to check breach exposure.";
      return;
    }
    breachResult.className = "breach-box";
    breachResult.textContent = "Checking HIBP k-anonymity range API (only 5-char SHA-1 prefix transmitted)...";
    try {
      const hash = await sha1Hex(pwd);
      const prefix = hash.slice(0, 5);
      const suffix = hash.slice(5);
      const resp = await fetch("https://api.pwnedpasswords.com/range/" + prefix, {
        headers: { "Add-Padding": "true" }
      });
      if (!resp.ok) throw new Error("API error");
      const text = await resp.text();
      const match = text.split(/\r?\n/).find((line) => line.startsWith(suffix + ":"));
      if (match) {
        const count = Number(match.split(":")[1] || 0).toLocaleString();
        breachResult.className = "breach-box pwned";
        breachResult.textContent = `Breach Warning: This password appeared ${count} times in known public data breaches. Do NOT use it.`;
      } else {
        breachResult.className = "breach-box safe";
        breachResult.textContent = "No match found in the Have I Been Pwned breached-password corpus (checked via 5-char SHA-1 k-anonymity prefix).";
      }
    } catch {
      breachResult.className = "breach-box";
      breachResult.textContent = "Could not reach api.pwnedpasswords.com (offline or blocked). Local analysis remains active.";
    }
  });

  // ── CSPRNG Generator ─────────────────────────────────────────────────────
  const genModeRandom = document.getElementById("genModeRandom");
  const genModePhrase = document.getElementById("genModePhrase");
  const genRandomOpts = document.getElementById("genRandomOpts");
  const genPhraseOpts = document.getElementById("genPhraseOpts");
  const genLen = document.getElementById("genLen");
  const genLenLabel = document.getElementById("genLenLabel");
  const genWords = document.getElementById("genWords");
  const genWordsLabel = document.getElementById("genWordsLabel");
  const genOutput = document.getElementById("genOutput");
  const genBtn = document.getElementById("genBtn");
  const genCopyBtn = document.getElementById("genCopyBtn");
  const genUseBtn = document.getElementById("genUseBtn");
  const genStatus = document.getElementById("genStatus");

  let genMode = "random";

  genModeRandom?.addEventListener("click", () => {
    genMode = "random";
    genModeRandom.classList.add("active");
    genModePhrase.classList.remove("active");
    genRandomOpts.classList.remove("hidden");
    genPhraseOpts.classList.add("hidden");
  });

  genModePhrase?.addEventListener("click", () => {
    genMode = "passphrase";
    genModePhrase.classList.add("active");
    genModeRandom.classList.remove("active");
    genPhraseOpts.classList.remove("hidden");
    genRandomOpts.classList.add("hidden");
  });

  genLen?.addEventListener("input", () => { genLenLabel.textContent = genLen.value; });
  genWords?.addEventListener("input", () => { genWordsLabel.textContent = genWords.value; });

  function generate() {
    if (!genOutput) return;
    if (genMode === "passphrase") {
      genOutput.value = window.CipherForgeEngine.generatePassphrase({
        wordCount: genWords.value,
        separator: document.getElementById("genSep").value,
        capitalize: document.getElementById("genCap").checked,
        includeNumber: document.getElementById("genNum").checked
      });
    } else {
      genOutput.value = window.CipherForgeEngine.generateRandomPassword({
        length: genLen.value,
        upper: document.getElementById("genUpper").checked,
        lower: document.getElementById("genLower").checked,
        digits: document.getElementById("genDigits").checked,
        symbols: document.getElementById("genSymbols").checked,
        excludeAmbiguous: document.getElementById("genNoAmbig").checked
      });
    }
    if (genStatus) genStatus.textContent = "Generated locally using Web Crypto CSPRNG (crypto.getRandomValues).";
  }

  genBtn?.addEventListener("click", generate);
  genCopyBtn?.addEventListener("click", async () => {
    if (!genOutput.value) return;
    try {
      await navigator.clipboard.writeText(genOutput.value);
      genStatus.textContent = "Copied to clipboard. Remember to clear clipboard after pasting.";
    } catch {
      genStatus.textContent = "Select the generated text and copy manually.";
    }
  });
  genUseBtn?.addEventListener("click", () => {
    if (!genOutput.value) generate();
    pwdInput.value = genOutput.value;
    runEvaluation();
  });

  // Initial sample generation ready in field
  if (genOutput) generate();
})();
