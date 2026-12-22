// Vard Tier-1 Psychoscript Plugin: Log Highlighter (Milestone 4)
//
// Synchronous, event-loop-free dirty-row log highlighter.
// Contract:
//   highlightRow(ctx) -> Array<{
//     startCol: number,   // inclusive UTF-16 index into ctx.text
//     endCol: number,     // exclusive UTF-16 index into ctx.text
//     fg?: [r, g, b],
//     bg?: [r, g, b],
//     bold?: boolean,
//     kind: string
//   }>

const RULES = [
  {
    kind: "error",
    priority: 100,
    fg: [248, 113, 113],
    bg: [127, 29, 29],
    bold: true,
    pattern: /\b(?:ERROR|FATAL|PANIC|CRITICAL|EMERG)\b/g,
  },
  {
    kind: "exception",
    priority: 90,
    fg: [244, 114, 182],
    bg: [131, 24, 67],
    bold: true,
    pattern:
      /\b(?:[A-Z][A-Za-z0-9_]*(?:Exception|Error)|Traceback|OOMKilled|SIGSEGV|Segmentation fault|panicked at)\b/g,
  },
  {
    kind: "http_5xx",
    priority: 85,
    fg: [248, 113, 113],
    bg: [127, 29, 29],
    bold: true,
    pattern: /(?:HTTP\/\d(?:\.\d)?\s+|status[=:\s]+|\bcode[=:\s]+)(5\d{2})\b/gi,
    captureGroup: 1,
  },
  {
    kind: "http_4xx",
    priority: 80,
    fg: [251, 146, 60],
    bg: [124, 45, 18],
    bold: true,
    pattern: /(?:HTTP\/\d(?:\.\d)?\s+|status[=:\s]+|\bcode[=:\s]+)(4\d{2})\b/gi,
    captureGroup: 1,
  },
  {
    kind: "warn",
    priority: 70,
    fg: [251, 191, 36],
    bg: [120, 53, 15],
    bold: true,
    pattern: /\b(?:WARN|WARNING)\b/g,
  },
  {
    kind: "ipv4",
    priority: 60,
    fg: [56, 189, 248],
    bg: null,
    bold: false,
    pattern:
      /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g,
  },
  {
    kind: "info",
    priority: 50,
    fg: [96, 165, 250],
    bg: null,
    bold: true,
    pattern: /\bINFO\b/g,
  },
];

function highlightRow(ctx) {
  if (!ctx || typeof ctx.text !== "string") {
    return [];
  }
  const text = ctx.text;
  if (text.trim().length === 0) {
    return [];
  }

  const candidates = [];

  for (let r = 0; r < RULES.length; r += 1) {
    const rule = RULES[r];
    rule.pattern.lastIndex = 0;
    let m;
    while ((m = rule.pattern.exec(text)) !== null) {
      if (m[0].length === 0) {
        rule.pattern.lastIndex += 1;
        continue;
      }
      let startCol = m.index;
      let endCol = m.index + m[0].length;
      if (rule.captureGroup && typeof m[rule.captureGroup] === "string") {
        const sub = m[rule.captureGroup];
        const offset = m[0].lastIndexOf(sub);
        if (offset >= 0) {
          startCol = m.index + offset;
          endCol = startCol + sub.length;
        }
      }
      if (endCol > startCol) {
        candidates.push({
          startCol,
          endCol,
          fg: rule.fg,
          bg: rule.bg,
          bold: rule.bold,
          kind: rule.kind,
          priority: rule.priority,
        });
      }
    }
  }

  if (candidates.length === 0) {
    return [];
  }

  // Resolve overlaps deterministically: higher priority wins, then earlier startCol, then longer span.
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    if (a.startCol !== b.startCol) return a.startCol - b.startCol;
    return b.endCol - b.startCol - (a.endCol - a.startCol);
  });

  const accepted = [];
  for (let i = 0; i < candidates.length; i += 1) {
    const cand = candidates[i];
    let overlaps = false;
    for (let j = 0; j < accepted.length; j += 1) {
      const ex = accepted[j];
      if (cand.startCol < ex.endCol && ex.startCol < cand.endCol) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) {
      accepted.push({
        startCol: cand.startCol,
        endCol: cand.endCol,
        fg: cand.fg,
        bg: cand.bg,
        bold: cand.bold,
        kind: cand.kind,
      });
    }
  }

  accepted.sort((a, b) => a.startCol - b.startCol);
  return accepted;
}

module.exports = {
  metadata() {
    return {
      id: "log-highlighter",
      name: "Log Highlighter",
      version: "1.0.0",
    };
  },
  highlightRow,
};
