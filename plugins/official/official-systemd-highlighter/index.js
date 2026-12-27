// Vard Official Curated Pack: systemd / journalctl log highlighter.
// Contract: highlightRow(ctx) -> Array<{startCol,endCol,fg?,bg?,bold?,kind}>.

const RULES = [
  {
    kind: "systemd_failed",
    priority: 100,
    fg: [248, 113, 113],
    bg: [127, 29, 29],
    bold: true,
    pattern: /\b(?:Failed|failed|failure|inactive \(dead\)|Failed with result)\b/g,
  },
  {
    kind: "systemd_priority",
    priority: 90,
    fg: [251, 191, 36],
    bg: null,
    bold: true,
    pattern: /\b(?:emerg|alert|crit|err|warning|notice|info|debug)\b/gi,
  },
  {
    kind: "systemd_unit",
    priority: 80,
    fg: [56, 189, 248],
    bg: null,
    bold: true,
    pattern: /\b[A-Za-z0-9@_.-]+\.(?:service|socket|timer|target|mount|slice|scope|device|swap|path|automount)\b/g,
  },
  {
    kind: "systemd_pid",
    priority: 70,
    fg: [147, 197, 253],
    bg: null,
    bold: false,
    pattern: /\b(?:PID|Main PID|Process|Code):?\s*\d+\b/g,
  },
  {
    kind: "systemd_timestamp",
    priority: 60,
    fg: [148, 163, 184],
    bg: null,
    bold: false,
    pattern: /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b/g,
  },
  {
    kind: "systemd_state",
    priority: 50,
    fg: [134, 239, 172],
    bg: null,
    bold: false,
    pattern: /\b(?:Active|Loaded|Since|TriggeredBy):/g,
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
      id: "official-systemd-highlighter",
      name: "systemd / journalctl 高亮",
      version: "1.0.0",
    };
  },
  highlightRow,
};
