// Vard Official Curated Pack: Java / Rust stacktrace highlighter.
// Contract: highlightRow(ctx) -> Array<{startCol,endCol,fg?,bg?,bold?,kind}>.

const RULES = [
  {
    kind: "rust_panic",
    priority: 100,
    fg: [248, 113, 113],
    bg: [127, 29, 29],
    bold: true,
    pattern: /\b(?:panicked at|thread '[^']+' panicked|RUST_BACKTRACE)\b/g,
  },
  {
    kind: "jvm_exception",
    priority: 95,
    fg: [244, 114, 182],
    bg: [131, 24, 67],
    bold: true,
    pattern: /\b(?:[a-z][a-z0-9_]*\.)+[A-Z][A-Za-z0-9_]*(?:Exception|Error|Throwable)\b/g,
  },
  {
    kind: "jvm_cause",
    priority: 90,
    fg: [251, 146, 60],
    bg: null,
    bold: true,
    pattern: /\b(?:Caused by|Suppressed):\s*/g,
  },
  {
    kind: "jvm_frame",
    priority: 80,
    fg: [147, 197, 253],
    bg: null,
    bold: false,
    pattern: /\bat\s+[A-Za-z0-9_.$]+\([^)]*\)/g,
  },
  {
    kind: "rust_frame",
    priority: 70,
    fg: [147, 197, 253],
    bg: null,
    bold: false,
    pattern: /^\s*\d+:\s+[^\s]+/g,
  },
  {
    kind: "source_location",
    priority: 60,
    fg: [56, 189, 248],
    bg: null,
    bold: false,
    pattern: /\b[A-Za-z0-9_./-]+\.(?:rs|java|kt|scala):\d+(?::\d+)?/g,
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
      const startCol = m.index;
      const endCol = m.index + m[0].length;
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
      id: "official-java-rust-stacktrace-highlighter",
      name: "Java / Rust 堆栈高亮",
      version: "1.0.0",
    };
  },
  highlightRow,
};
