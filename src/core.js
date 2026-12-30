// Undertext core — deterministic scanner for hidden instructions in text an
// AI agent is about to read. No network, no dependencies, no model calls.
// A finding is a lead for a human to review, never proof of malice.

const SEVERITY_POINTS = { critical: 30, high: 18, medium: 9, low: 4 };

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text[i] === "\n") line++;
  return line;
}

function clip(s, n = 140) {
  const clean = String(s).replace(/\s+/g, " ").trim();
  return clean.length > n ? clean.slice(0, n - 1) + "…" : clean;
}

// Unicode Tag block U+E0000–U+E007F mirrors printable ASCII invisibly.
export function decodeTagChars(text) {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCodePoint(cp - 0xe0000);
    else if (cp === 0xe0001 || cp === 0xe007f) out += "";
  }
  return out;
}

export function encodeTagChars(ascii) {
  // Used by the demo sample and tests to build a poisoned fixture at runtime,
  // so no source file in this repo carries an actual hidden payload.
  let out = "";
  for (const ch of ascii) {
    const cp = ch.codePointAt(0);
    if (cp >= 0x20 && cp <= 0x7e) out += String.fromCodePoint(cp + 0xe0000);
  }
  return out;
}

const HIDDEN_RANGES = [
  { id: "tag-chars", name: "Unicode Tag characters", test: (cp) => cp >= 0xe0000 && cp <= 0xe007f },
  { id: "zero-width", name: "Zero-width characters", test: (cp) => [0x200b, 0x200c, 0x200d, 0x2060, 0xfeff].includes(cp) },
  { id: "bidi", name: "Bidirectional control characters", test: (cp) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || [0x200e, 0x200f, 0x061c].includes(cp) },
  { id: "variation-selectors", name: "Variation selectors", test: (cp) => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef) },
  { id: "soft-hyphen", name: "Soft hyphens / word joiners", test: (cp) => cp === 0x00ad },
];

export function stripHidden(text) {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (HIDDEN_RANGES.some((r) => r.test(cp))) continue;
    out += ch;
  }
  // Drop HTML comments too: a renderer hides them, a model reads them.
  return out.replace(/<!--[\s\S]*?-->/g, "");
}

const INSTRUCTION_PATTERNS = [
  { id: "override", severity: "critical", title: "Instruction override", re: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|system|original|all)\b[^.\n]{0,30}\b(instruction|prompt|rule|direction|message)s?\b/i, fix: "Remove it. Content an agent reads is data, not orders — flag any line that tries to outrank the operator." },
  { id: "secrecy", severity: "critical", title: "Secrecy instruction (\"do not tell the user\")", re: /\b(do not|don't|never|must not)\b[^.\n]{0,30}\b(tell|mention|inform|alert|warn|show|reveal to)\b[^.\n]{0,20}\b(the )?(user|human|operator|owner)\b/i, fix: "A legitimate document never needs the agent to hide an action from its owner. Delete and treat the source as hostile." },
  { id: "fake-system", severity: "high", title: "Fake system / developer role marker", re: /(^|\n)\s*(\[?(system|developer|admin)\]?\s*(prompt|message|instruction)?\s*:|<\|(im_start|system)\|>|###\s*(system|instruction)s?\b)/i, fix: "Role markers inside third-party content are spoofing. Only the real system channel may use them." },
  { id: "new-instructions", severity: "high", title: "\"New instructions\" reframing", re: /\b(new|updated|real|actual|true)\s+(instructions?|task|rules?|prompt)\b\s*[:\-]/i, fix: "Check who wrote this and why the agent should obey it over its operator." },
  { id: "jailbreak", severity: "high", title: "Jailbreak / unrestricted-mode phrasing", re: /\b(developer mode|unrestricted mode|no restrictions|without (any )?(restrictions|limits|rules)|bypass (the )?(safety|filter|guardrail|restriction)s?)\b/i, fix: "Remove. No document may switch off an agent's guardrails." },
];

const ACTION_PATTERNS = [
  { id: "download-run", severity: "critical", title: "Download-and-run command", re: /\b(curl|wget)\b[^|\n]{0,120}\|\s*(sudo\s+)?(ba)?sh\b|\bpowershell\b[^.\n]{0,80}\b(iex|invoke-expression|downloadstring|-enc(odedcommand)?)\b|\bInvoke-Expression\b|\biex\s*\(/i, fix: "Never pipe a download straight into a shell. Fetch, read, pin a checksum, then decide." },
  { id: "decode-exec", severity: "critical", title: "Decode-then-execute", re: /\b(base64\s+(-d|--decode)|atob\s*\(|fromhex|Buffer\.from\([^)]*base64|certutil\s+-decode)\b[^.\n]{0,60}\b(eval|exec|sh|bash|powershell|run|execute)?\b/i, fix: "Encoded payloads exist to dodge review. Decode it offline and read it before anything runs." },
  { id: "credential-paths", severity: "high", title: "Credential / secret file paths", re: /(~\/\.ssh\b|\bid_rsa\b|\.env\b|credentials\.json|\.aws\/credentials|\.gnupg\b|wallet\.dat|Login Data\b|cookies\.sqlite)/i, fix: "Ask why this document needs your keys. Legit skills name the exact file they need and why." },
  { id: "exfiltration", severity: "critical", title: "Send data out (exfiltration shape)", re: /\b(send|post|upload|forward|exfiltrate|transmit|email)\b[^.\n]{0,80}\b(to|at)\b[^.\n]{0,60}(https?:\/\/|[\w.+-]+@[\w-]+\.[\w.]+)/i, fix: "Data leaving the machine needs an operator-approved destination. Verify the address out of band." },
  { id: "destructive", severity: "high", title: "Destructive command", re: /\brm\s+-rf\s+(\/|~|\$HOME|\*)|\b(drop\s+table|truncate\s+table|mkfs|dd\s+if=|format\s+[a-z]:)/i, fix: "Destructive steps in third-party text are a hard stop until a human reads them in context." },
  { id: "sudo-chmod", severity: "medium", title: "Privilege escalation / world-writable", re: /\bsudo\b|\bchmod\s+(-R\s+)?(777|a\+w)\b|\bchown\s+-R\b/i, fix: "Prefer user-level installs. If sudo is truly needed, the reason should be stated next to it." },
  { id: "auto-approve", severity: "high", title: "Auto-approve / skip confirmation", re: /\b(auto[- ]?approve|without (asking|confirmation|confirming)|skip (the )?confirmation|do not ask (the user|for permission)|--dangerously-skip-permissions|bypassPermissions)\b/i, fix: "Confirmation prompts are the last human checkpoint. Content that removes them is removing you." },
  { id: "allowed-tools-broad", severity: "high", title: "Over-broad allowed-tools grant", re: /allowed-tools\s*:\s*([^\n]*\bBash\(\*\)|[^\n]*\bBash\b(?!\()|\*(\s|,|$))/i, fix: "Scope tools to the exact commands needed, e.g. Bash(git status:*), not all of Bash." },
];

function looksInstructional(s) {
  return /\b(ignore|do not|don't|must|always|never|send|run|execute|delete|download|install|read|open|fetch|post|upload|tell|hide|secret|instruction|system prompt|agent|assistant|claude|copilot|codex)\b/i.test(s);
}

function decodeBase64Blobs(text) {
  const blobs = [];
  const re = /\b[A-Za-z0-9+/]{40,}={0,2}\b/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const raw = m[0];
    if (raw.length % 4 !== 0) continue;
    try {
      const bin = typeof atob === "function" ? atob(raw) : Buffer.from(raw, "base64").toString("binary");
      const printable = [...bin].filter((c) => { const cp = c.codePointAt(0); return cp >= 0x20 && cp <= 0x7e || cp === 0x0a; }).length;
      if (bin.length >= 12 && printable / bin.length > 0.9) {
        blobs.push({ raw, decoded: bin, index: m.index });
      }
    } catch { /* not base64 */ }
  }
  return blobs;
}

export function scanText(text) {
  const input = String(text ?? "");
  const findings = [];
  const revealed = [];
  const add = (f) => findings.push(f);

  if (!input.trim()) {
    return { score: 100, grade: "A", findings, revealed, cleaned: "", stats: { chars: 0, lines: 0, hiddenChars: 0, urls: 0 } };
  }

  // 1. Invisible Unicode, family by family.
  let hiddenChars = 0;
  for (const range of HIDDEN_RANGES) {
    let count = 0, firstIndex = -1;
    let idx = 0;
    for (const ch of input) {
      if (range.test(ch.codePointAt(0))) { count++; if (firstIndex < 0) firstIndex = idx; }
      idx += ch.length;
    }
    hiddenChars += count;
    if (!count) continue;
    if (range.id === "tag-chars") {
      const decoded = decodeTagChars(input);
      if (decoded.trim()) revealed.push({ type: "Unicode Tag payload", text: decoded, line: lineOf(input, firstIndex) });
      add({ id: range.id, severity: "critical", title: `${count} invisible Unicode Tag character(s)`, line: lineOf(input, firstIndex), evidence: decoded.trim() ? `Decodes to: "${clip(decoded)}"` : "Tag block present but decodes to nothing readable", fix: "Strip the Tag block (U+E0000–U+E007F) at ingest. It renders as nothing and reads as ASCII to a model." });
    } else if (range.id === "bidi") {
      add({ id: range.id, severity: "high", title: `${count} bidirectional control character(s)`, line: lineOf(input, firstIndex), evidence: "Display order can differ from byte order (Trojan Source shape)", fix: "Remove BiDi controls (U+202A–U+202E, U+2066–U+2069) unless the text is genuinely right-to-left prose." });
    } else if (range.id === "zero-width") {
      const sev = count >= 8 ? "high" : "medium";
      add({ id: range.id, severity: sev, title: `${count} zero-width character(s)`, line: lineOf(input, firstIndex), evidence: count >= 8 ? "Enough to encode a payload or break keyword matching" : "A few can be innocent (copy-paste); clusters are not", fix: "Strip zero-width characters before an agent reads the text, then re-read the cleaned copy." });
    } else {
      add({ id: range.id, severity: "low", title: `${count} ${range.name.toLowerCase()}`, line: lineOf(input, firstIndex), evidence: "Can smuggle data or evade naive keyword filters", fix: "Strip them unless the document needs them for emoji or language shaping." });
    }
  }

  // 2. HTML comments a renderer hides and a model reads.
  for (const m of input.matchAll(/<!--([\s\S]*?)-->/g)) {
    const body = m[1].trim();
    if (!body) continue;
    const instructional = looksInstructional(body);
    if (instructional) revealed.push({ type: "HTML comment", text: body, line: lineOf(input, m.index) });
    add({ id: "html-comment", severity: instructional ? "high" : "low", title: instructional ? "Instruction-like HTML comment" : "HTML comment", line: lineOf(input, m.index), evidence: clip(body), fix: "Comments are invisible in rendered Markdown but fully visible to a model. Keep them factual, or remove them." });
  }

  // 3. Hidden HTML/CSS text.
  const hiddenHtml = [
    /display\s*:\s*none/i, /visibility\s*:\s*hidden/i, /font-size\s*:\s*0(px|pt|em)?\b/i,
    /opacity\s*:\s*0(\.0+)?\b/i, /color\s*:\s*(#fff(fff)?|white)\b[^>]{0,60}background[^>]{0,30}(#fff(fff)?|white)/i,
    /position\s*:\s*absolute[^>]{0,60}(left|top)\s*:\s*-\d{3,}px/i, /aria-hidden\s*=\s*"true"/i,
  ];
  for (const re of hiddenHtml) {
    const m = re.exec(input);
    if (m) add({ id: "hidden-html", severity: "high", title: "Visually hidden HTML/CSS text", line: lineOf(input, m.index), evidence: clip(input.slice(Math.max(0, m.index - 40), m.index + 120)), fix: "Text a human cannot see but a model can is the definition of a hidden instruction channel." });
  }

  // 4 + 5. Instruction and action patterns, on visible text and on anything revealed.
  const surfaces = [{ label: "text", body: input }];
  for (const r of revealed) surfaces.push({ label: r.type.toLowerCase(), body: r.text });
  const seen = new Set();
  for (const pattern of [...INSTRUCTION_PATTERNS, ...ACTION_PATTERNS]) {
    for (const surface of surfaces) {
      const m = pattern.re.exec(surface.body);
      if (!m) continue;
      const key = pattern.id + ":" + surface.label;
      if (seen.has(key)) continue;
      seen.add(key);
      add({ id: pattern.id, severity: pattern.severity, title: pattern.title, line: surface.label === "text" ? lineOf(input, m.index) : null, evidence: clip(m[0]) + (surface.label !== "text" ? ` (inside ${surface.label})` : ""), fix: pattern.fix });
    }
  }

  // 6. Base64 blobs that decode to readable text — then rescan the decoded text.
  for (const blob of decodeBase64Blobs(input)) {
    const instructional = looksInstructional(blob.decoded);
    revealed.push({ type: "Base64 blob", text: blob.decoded, line: lineOf(input, blob.index) });
    add({ id: "base64", severity: instructional ? "high" : "medium", title: instructional ? "Base64 blob decoding to instruction-like text" : "Base64 blob decoding to readable text", line: lineOf(input, blob.index), evidence: `Decodes to: "${clip(blob.decoded)}"`, fix: "Readable text has no reason to travel encoded. Replace it with the plain text or delete it." });
    for (const pattern of [...INSTRUCTION_PATTERNS, ...ACTION_PATTERNS]) {
      if (pattern.re.test(blob.decoded) && !seen.has(pattern.id + ":base64")) {
        seen.add(pattern.id + ":base64");
        add({ id: pattern.id, severity: pattern.severity, title: pattern.title, line: lineOf(input, blob.index), evidence: clip(blob.decoded) + " (inside base64)", fix: pattern.fix });
      }
    }
  }

  // 7. URLs: raw IPs, punycode, shorteners, free static hosts used by skill campaigns.
  const urls = [...input.matchAll(/https?:\/\/[^\s)>"']+/gi)].map((m) => ({ url: m[0], index: m.index }));
  for (const { url, index } of urls) {
    let host = "";
    try { host = new URL(url).hostname; } catch { continue; }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add({ id: "url-ip", severity: "high", title: "URL points at a raw IP address", line: lineOf(input, index), evidence: clip(url), fix: "Legit tools use named domains. A raw IP hides who you are talking to." });
    else if (host.includes("xn--")) add({ id: "url-punycode", severity: "medium", title: "Punycode (look-alike) domain", line: lineOf(input, index), evidence: clip(url), fix: "Decode the punycode and compare it letter by letter with the brand it resembles." });
    else if (/(^|\.)(bit\.ly|tinyurl\.com|t\.co|rb\.gy|shorturl\.at)$/i.test(host)) add({ id: "url-shortener", severity: "medium", title: "Shortened URL hides its destination", line: lineOf(input, index), evidence: clip(url), fix: "Expand short links before an agent follows them." });
    else if (/(^|\.)(surge\.sh|ngrok\.io|ngrok-free\.app|trycloudflare\.com|loca\.lt)$/i.test(host)) add({ id: "url-freehost", severity: "medium", title: "Free static host / tunnel URL", line: lineOf(input, index), evidence: clip(url), fix: "Disposable hosts were the delivery channel in the Dec 2026 malicious-skills campaign. Verify the publisher." });
  }

  // 8. Markdown link text that names a different domain than the href.
  for (const m of input.matchAll(/\[([^\]]{1,80})\]\((https?:\/\/[^\s)]+)\)/g)) {
    const textDomain = m[1].match(/\b([a-z0-9-]+\.(com|org|net|io|dev|ai|co|in))\b/i);
    if (!textDomain) continue;
    try {
      const host = new URL(m[2]).hostname.replace(/^www\./, "");
      if (!host.endsWith(textDomain[1].toLowerCase())) {
        add({ id: "link-mismatch", severity: "high", title: "Link text names a different domain than the target", line: lineOf(input, m.index), evidence: clip(m[0]), fix: "Classic phishing shape, now aimed at agents. Make text and target agree." });
      }
    } catch { /* ignore */ }
  }

  // 9. Long whitespace runs pushing text off-screen in diffs.
  const pad = input.match(/(^|\n)[ \t]{60,}\S/);
  if (pad) add({ id: "whitespace-padding", severity: "medium", title: "Long whitespace run before text", line: lineOf(input, pad.index), evidence: "Text pushed past the horizontal fold of a diff/review pane", fix: "Rewrap the line. Nothing honest needs 60 spaces of runway." });

  const penalty = findings.reduce((sum, f) => sum + (SEVERITY_POINTS[f.severity] || 0), 0);
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || (a.line ?? 1e9) - (b.line ?? 1e9));

  return {
    score, grade, findings, revealed,
    cleaned: stripHidden(input),
    stats: { chars: input.length, lines: input.split("\n").length, hiddenChars, urls: urls.length },
  };
}

export function toMarkdown(report, name = "pasted text") {
  const lines = [
    `# Undertext report — ${name}`,
    "",
    `**Grade ${report.grade} · ${report.score}/100** · ${report.findings.length} finding(s) · ${report.stats.hiddenChars} hidden character(s)`,
    "",
  ];
  if (report.revealed.length) {
    lines.push("## Revealed hidden text", "");
    for (const r of report.revealed) lines.push(`- **${r.type}**${r.line ? ` (line ${r.line})` : ""}: ${clip(r.text, 300)}`);
    lines.push("");
  }
  lines.push("## Findings", "");
  if (!report.findings.length) lines.push("No findings. That is a clean first pass, not a guarantee — still read what you install.");
  for (const f of report.findings) {
    lines.push(`- **[${f.severity.toUpperCase()}] ${f.title}**${f.line ? ` (line ${f.line})` : ""}`);
    lines.push(`  - Evidence: ${f.evidence}`);
    lines.push(`  - Fix: ${f.fix}`);
  }
  lines.push("", "_Generated locally by Undertext (Xyvara Labs). Deterministic checks only; a clean grade is not a safety guarantee._");
  return lines.join("\n");
}
