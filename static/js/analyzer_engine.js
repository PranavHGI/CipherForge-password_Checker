/**
 * CipherForge Zero-Knowledge Client-Side Analyzer Engine.
 * Mirrors the Python hybrid engine so passwords NEVER leave the browser by default.
 */
(function (global) {
  "use strict";

  const COMMON_SET = new Set([
    "123456", "1234567", "12345678", "123456789", "1234567890", "0123456789",
    "12345", "1234", "111111", "000000", "654321", "987654321", "121212", "112233",
    "123123", "7777777", "88888888", "999999", "password", "password1", "password12",
    "password123", "password1234", "passw0rd", "admin", "admin123", "administrator",
    "root", "root123", "qwerty", "qwerty123", "qwertyuiop", "asdfgh", "asdfghjkl",
    "zxcvbn", "zxcvbnm", "1qaz2wsx", "1q2w3e4r", "qazwsx", "welcome", "welcome123",
    "letmein", "letmein123", "monkey", "dragon", "master", "sunshine", "princess",
    "football", "baseball", "cricket", "iloveyou", "trustno1", "starwars", "superman",
    "batman", "shadow", "mustang", "secret", "secret123", "default", "changeme",
    "test", "test123", "hello123", "hello1234", "abc123", "abc12345", "abcdef",
    "india123", "rahul123", "amit123", "priya123", "pass1234", "loveyou"
  ]);

  const BASE_WORDS = [
    "password", "passwd", "admin", "welcome", "qwerty", "letmein", "master",
    "dragon", "monkey", "shadow", "sunshine", "football", "cricket", "iloveyou",
    "secret", "login", "guest", "default", "changeme", "hello", "india",
    "mumbai", "delhi", "summer", "winter", "spring", "autumn", "matrix", "ninja"
  ];

  const KEYBOARD_SEQS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop",
    "1234567890", "1qaz2wsx3edc4rfv", "qazwsxedcrfvtgbyhn", "!@#$%^&*()"
  ];

  const LEET_MAP = {
    "@": "a", "4": "a", "8": "b", "(": "c", "3": "e", "6": "g", "9": "g",
    "#": "h", "!": "i", "1": "i", "|": "l", "0": "o", "$": "s", "5": "s",
    "+": "t", "7": "t", "2": "z"
  };

  const PASSPHRASE_WORDS = [
    "amber", "anchor", "apricot", "atlas", "badger", "bamboo", "beacon", "breeze",
    "bridge", "cactus", "canyon", "carbon", "cedar", "cipher", "citadel", "cobalt",
    "comet", "compass", "copper", "coral", "cosmos", "crater", "crimson", "crystal",
    "dagger", "delta", "desert", "dolphin", "drift", "eclipse", "ember", "emerald",
    "falcon", "feather", "ferry", "fjord", "flint", "forest", "fossil", "frost",
    "galaxy", "garden", "garnet", "geyser", "glacier", "granite", "harbor", "hazel",
    "horizon", "indigo", "island", "ivory", "jasper", "jigsaw", "jungle", "kayak",
    "lantern", "laurel", "ledger", "lemon", "lichen", "linden", "lotus", "lumen",
    "magnet", "mango", "marble", "meadow", "meteor", "mirror", "monarch", "mosaic",
    "nectar", "nebula", "nickel", "nutmeg", "oasis", "obsidian", "ocean", "olive",
    "onyx", "orchid", "osprey", "otter", "oxygen", "paddle", "panther", "pebble",
    "pelican", "pepper", "phoenix", "pillar", "planet", "plasma", "polar", "prism",
    "quartz", "quiver", "radar", "rapids", "raven", "redwood", "ribbon", "ridge",
    "ripple", "river", "rocket", "saffron", "saturn", "sequoia", "shadow", "shield",
    "silver", "skyline", "solstice", "sparrow", "spruce", "summit", "sunset", "tempest",
    "thunder", "timber", "topaz", "tundra", "tunnel", "turbine", "valley", "vector",
    "velvet", "vertex", "vessel", "violet", "voyage", "walnut", "willow", "zenith"
  ];

  function normalizeLeet(str) {
    return str.toLowerCase().replace(/[@48(369#!1|0$5+72]/g, (ch) => LEET_MAP[ch] || ch);
  }

  function findSequences(text, minLen = 4) {
    const found = new Set();
    const s = text.toLowerCase();
    for (let i = 0; i < s.length; i++) {
      if (!/[a-z0-9]/.test(s[i])) continue;
      let j = i;
      while (j + 1 < s.length && /[a-z0-9]/.test(s[j + 1])) {
        const sameType = (/\d/.test(s[j]) === /\d/.test(s[j + 1]));
        if (sameType && s.charCodeAt(j + 1) - s.charCodeAt(j) === 1) j++;
        else break;
      }
      if (j - i + 1 >= minLen) found.add(s.slice(i, j + 1));

      j = i;
      while (j + 1 < s.length && /[a-z0-9]/.test(s[j + 1])) {
        const sameType = (/\d/.test(s[j]) === /\d/.test(s[j + 1]));
        if (sameType && s.charCodeAt(j) - s.charCodeAt(j + 1) === 1) j++;
        else break;
      }
      if (j - i + 1 >= minLen) found.add(s.slice(i, j + 1));
    }
    return Array.from(found);
  }

  function findKeyboardWalks(text, minLen = 4) {
    const lower = text.toLowerCase();
    const found = new Set();
    for (const seq of KEYBOARD_SEQS) {
      const rev = seq.split("").reverse().join("");
      for (const cand of [seq, rev]) {
        for (let i = 0; i <= cand.length - minLen; i++) {
          const chunk = cand.slice(i, i + minLen);
          if (lower.includes(chunk)) found.add(chunk);
        }
      }
    }
    return Array.from(found);
  }

  function formatDuration(seconds) {
    if (seconds < 0.001) return "Instant (< 1 ms)";
    if (seconds < 1) return Math.round(seconds * 1000) + " ms";
    if (seconds < 60) return seconds.toFixed(1) + " sec";
    const mins = seconds / 60;
    if (mins < 60) return mins.toFixed(1) + " min";
    const hrs = mins / 60;
    if (hrs < 24) return hrs.toFixed(1) + " hrs";
    const days = hrs / 24;
    if (days < 365.25) return Math.round(days) + " days";
    const yrs = days / 365.25;
    if (yrs < 1e3) return Math.round(yrs) + " years";
    if (yrs < 1e6) return (yrs / 1e3).toFixed(1) + "k years";
    if (yrs < 1e9) return (yrs / 1e6).toFixed(1) + "M years";
    if (yrs < 1e12) return (yrs / 1e9).toFixed(1) + "B years";
    return "Centuries+";
  }

  function shannonEntropy(pwd) {
    if (!pwd) return 0;
    const freq = {};
    for (const ch of pwd) freq[ch] = (freq[ch] || 0) + 1;
    let h = 0;
    for (const k of Object.keys(freq)) {
      const p = freq[k] / pwd.length;
      h -= p * Math.log2(p);
    }
    return h * pwd.length;
  }

  function analyzeLocal(password, personalInfo = []) {
    if (!password) {
      return {
        empty: true, length: 0, score: 0, strength_level: "Empty",
        effective_entropy_bits: 0, patterns: [], suggestions: [],
        crack_times: [], policies: [], is_common: false,
        has_uppercase: false, has_lowercase: false, has_number: false, has_special_char: false
      };
    }

    const length = password.length;
    const lower = password.toLowerCase();
    const leet = normalizeLeet(password);
    const alphaOnly = leet.replace(/[^a-z0-9]/g, "");
    const alphaLeet = leet.replace(/[^a-z]/g, "");

    const has_upper = /[A-Z]/.test(password);
    const has_lower = /[a-z]/.test(password);
    const has_digit = /\d/.test(password);
    const has_symbol = /[^A-Za-z0-9\s]/.test(password);
    const has_unicode = /[^\x00-\x7F]/.test(password);
    const isLongPassphrase = length >= 18 && (password.includes(" ") || (password.match(/[-_./]/g) || []).length >= 2);

    const is_common = COMMON_SET.has(lower) || COMMON_SET.has(leet) || COMMON_SET.has(alphaOnly);
    const issues = [];
    let penalty = 0;

    if (/(.)\1{2,}/.test(password)) {
      issues.push({
        code: "repeated_chars",
        label: "Repeated characters",
        severity: isLongPassphrase ? "medium" : "high",
        detail: "Contains 3 or more identical characters in a row."
      });
      penalty += 9;
    }

    const seqs = findSequences(password, 4);
    if (seqs.length) {
      issues.push({
        code: "sequential_pattern",
        label: "Sequential characters",
        severity: isLongPassphrase ? "low" : "high",
        detail: "Predictable sequence detected: " + seqs.slice(0, 3).join(", ")
      });
      penalty += isLongPassphrase ? 4 : seqs[0].length * 3.4;
    }

    const walks = findKeyboardWalks(password, 4);
    if (walks.length) {
      issues.push({
        code: "keyboard_walk",
        label: "Keyboard walk",
        severity: isLongPassphrase ? "medium" : "high",
        detail: "Adjacent keyboard pattern detected: " + walks.slice(0, 3).join(", ")
      });
      penalty += isLongPassphrase ? 5 : walks[0].length * 3.8;
    }

    const hitWord = BASE_WORDS.find((w) => w.length >= 5 && alphaLeet.includes(w));
    if (hitWord && !(isLongPassphrase && hitWord.length < 6)) {
      issues.push({
        code: "leetspeak_word",
        label: "Predictable / mutated dictionary word",
        severity: length < 16 ? "high" : "medium",
        detail: "Contains a common word even after normalizing substitutions (@→a, 0→o, 1→i, $→s)."
      });
      penalty += isLongPassphrase ? 6 : hitWord.length * 4.0;
    }

    if (/^\d+$/.test(password)) {
      issues.push({
        code: "numeric_only",
        label: "Numbers only",
        severity: "high",
        detail: "Digits-only passwords have a small keyspace."
      });
      penalty += 12;
    }

    if (/(?:19[5-9]\d|20[0-3]\d)/.test(password)) {
      issues.push({
        code: "year_pattern",
        label: "Contains calendar year",
        severity: isLongPassphrase ? "low" : "medium",
        detail: "Common years (1950–2039) are heavily prioritized by cracking dictionaries."
      });
      penalty += isLongPassphrase ? 2.5 : 8;
    }

    if (/^[A-Za-z]{3,14}[@!#$%^&*._-]?[0-9]{1,5}[!@#$%^&*]?$/.test(password)) {
      issues.push({
        code: "predictable_suffix",
        label: "Word + predictable suffix",
        severity: "high",
        detail: "Name/Word + Symbol + Digits (e.g., Rahul@123) is the #1 targeted template."
      });
      penalty += 12;
    }

    const cleanPersonal = personalInfo
      .flatMap((v) => String(v || "").toLowerCase().split(/[\s@._\-+,]+/))
      .filter((t) => t.length >= 3);
    if (cleanPersonal.some((tok) => lower.includes(tok) || leet.includes(tok))) {
      issues.push({
        code: "personal_info",
        label: "Contains personal information",
        severity: "high",
        detail: "Includes part of your name, email, username, or birth year."
      });
      penalty += 18;
    }

    let pool = 0;
    if (has_lower) pool += 26;
    if (has_upper) pool += 26;
    if (has_digit) pool += 10;
    if (has_symbol) pool += 32;
    if (password.includes(" ")) pool += 1;
    if (has_unicode) pool += 64;
    pool = Math.max(pool, 1);

    const poolEntropy = length * Math.log2(pool);
    const shannon = shannonEntropy(password);
    const rawEntropy = Math.min(poolEntropy, shannon * 1.15 + length * 1.2);
    let effEntropy = Math.max(0, rawEntropy - penalty);
    if (is_common) effEntropy = Math.min(effEntropy, 12);

    let score = Math.min(100, (effEntropy / 75) * 100);
    const divCount = [has_upper, has_lower, has_digit, has_symbol].filter(Boolean).length;
    if (divCount >= 3 && length >= 12 && !is_common) score = Math.min(100, score + 6);
    if (length >= 16 && !is_common && issues.length === 0) score = Math.min(100, score + 8);

    const hasCritPattern = issues.some((i) =>
      ["leetspeak_word", "keyboard_walk", "predictable_suffix"].includes(i.code)
    );
    if (is_common) score = Math.min(score, 18);
    else if (issues.some((i) => i.code === "personal_info")) score = Math.min(score, 32);
    else if (length < 8) score = Math.min(score, 34);
    else if (hasCritPattern && length < 15) score = Math.min(score, 44);

    score = Math.round(Math.max(0, Math.min(100, score)));
    const strength_level = (score < 40 || is_common || length < 8) ? "Weak" : (score < 70 ? "Medium" : "Strong");

    const guesses = Math.pow(2, Math.min(effEntropy, 90));
    const crack_times = [
      { scenario: "Online (throttled)", rate: "100 / hour", time: formatDuration(guesses / (100 / 3600)) },
      { scenario: "Online (unthrottled)", rate: "10 / sec", time: formatDuration(guesses / 10) },
      { scenario: "Offline (slow hash: Argon2/bcrypt)", rate: "10k / sec", time: formatDuration(guesses / 1e4) },
      { scenario: "Offline (fast hash: MD5/SHA-1 GPU)", rate: "100B / sec", time: formatDuration(guesses / 1e11) }
    ];

    const policies = [
      { standard: "NIST SP 800-63B", passed: length >= 8 && !is_common },
      { standard: "OWASP ASVS L2", passed: length >= 12 && !is_common && effEntropy >= 45 },
      { standard: "Enterprise Legacy", passed: length >= 12 && has_upper && has_lower && has_digit && has_symbol },
      { standard: "PCI-DSS 4.0", passed: length >= 12 && (has_upper || has_lower) && has_digit }
    ];

    const suggestions = [];
    if (is_common) suggestions.push({ priority: "critical", title: "Replace this commonly breached password", action: "Appears in common weak-password lists. Use a unique passphrase or generator." });
    issues.forEach((i) => {
      if (i.code === "personal_info") suggestions.push({ priority: "critical", title: "Remove personal details", action: "Do not include names, emails, or birth years." });
      if (i.code === "leetspeak_word") suggestions.push({ priority: "high", title: "Avoid l33tspeak substitutions", action: "Modern crackers automatically reverse @→a, 0→o, 1→i, $→s." });
      if (i.code === "keyboard_walk") suggestions.push({ priority: "high", title: "Break up keyboard walks", action: "Avoid adjacent keys like 'qwerty' or '1qaz'." });
      if (i.code === "sequential_pattern") suggestions.push({ priority: "high", title: "Avoid sequential runs", action: "Remove sequences like '1234' or 'abcd'." });
      if (i.code === "predictable_suffix") suggestions.push({ priority: "high", title: "Avoid Word + @ + 123 templates", action: "Use unrelated words instead of capitalized word + digits." });
      if (i.code === "year_pattern") suggestions.push({ priority: "medium", title: "Remove calendar years", action: "Years like 1998 or 2025 are tested first in dictionary rules." });
    });
    if (length < 8) suggestions.push({ priority: "critical", title: "Increase length immediately (15+ chars)", action: "Length beats symbol complexity against GPU cracking." });
    else if (length < 15 && strength_level !== "Strong") suggestions.push({ priority: "high", title: "Extend to 15+ characters", action: "Try a 4-word random passphrase separated by symbols." });
    if (!suggestions.length && strength_level === "Strong") {
      suggestions.push({ priority: "info", title: "Strong candidate — keep it unique", action: "Store in a password manager and enable MFA/2FA." });
    }

    return {
      empty: false, length, has_uppercase: has_upper, has_lowercase: has_lower,
      has_number: has_digit, has_special_char: has_symbol, is_common,
      score, strength_level, entropy_bits: Number(rawEntropy.toFixed(1)),
      effective_entropy_bits: Number(effEntropy.toFixed(1)),
      crack_times, patterns: issues, has_pattern: issues.length > 0,
      policies, suggestions
    };
  }

  function randomInt(max) {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] % max;
  }

  function generateRandomPassword(opts) {
    const len = Math.max(12, Math.min(64, Number(opts.length) || 20));
    let pools = [];
    if (opts.lower) pools.push("abcdefghijklmnopqrstuvwxyz");
    if (opts.upper) pools.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (opts.digits) pools.push("0123456789");
    if (opts.symbols) pools.push("!@#$%^&*()-_=+[]{}?");
    if (!pools.length) pools = ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"];
    if (opts.excludeAmbiguous) {
      pools = pools.map((p) => p.replace(/[0O1lI|`'"]/g, "")).filter(Boolean);
    }
    const combined = pools.join("");
    const chars = pools.map((p) => p[randomInt(p.length)]);
    while (chars.length < len) chars.push(combined[randomInt(combined.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join("");
  }

  function generatePassphrase(opts) {
    const count = Math.max(3, Math.min(8, Number(opts.wordCount) || 4));
    const sep = opts.separator ?? "-";
    const words = [];
    for (let i = 0; i < count; i++) {
      let w = PASSPHRASE_WORDS[randomInt(PASSPHRASE_WORDS.length)];
      if (opts.capitalize) w = w.charAt(0).toUpperCase() + w.slice(1);
      words.push(w);
    }
    if (opts.includeNumber) {
      const idx = randomInt(words.length);
      words[idx] += String(10 + randomInt(90));
    }
    return words.join(sep);
  }

  global.CipherForgeEngine = {
    analyzeLocal,
    generateRandomPassword,
    generatePassphrase
  };
})(window);
