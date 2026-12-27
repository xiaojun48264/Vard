// Vard Official Curated Pack: Nginx access/error log highlighter.
// Contract: highlightRow(ctx) -> Array<{startCol,endCol,fg?,bg?,bold?,kind}>.

const RULES = [
  {
    kind: "nginx_error",
    priority: 100,
    fg: [248, 113, 113],
    bg: [127, 29, 29],
    bold: true,
    pattern: /\b(?:emerg|alert|crit|error)\b/gi,
  },
  {
    kind: "nginx_5xx",
    priority: 95,
    fg: [248, 113, 113],
    bg: [127, 29, 29],
    bold: true,
    pattern: /(?:HTTP\/\d(?:\.\d)?"?\s+)(5\d{2})\b/g,
    captureGroup: 1,
  },
  {
    kind: "nginx_4xx",
    priority: 90,
    fg: [251, 146, 60],
    bg: [124, 45, 18],
    bold: true,
    pattern: /(?:HTTP\/\d(?:\.\d)?"?\s+)(4\d{2})\b/g,
    captureGroup: 1,
  },
  {
    kind: "nginx_method",
    priority: 80,
    fg: [147, 197, 253],
    bg: null,
    bold: true,
    pattern: /\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/g,
  },
  {
    kind: "nginx_path",
    priority: 70,
    fg: [56, 189, 248],
    bg: null,
    bold: false,
    pattern: /(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\/[^\s"]*)/g,
    captureGroup: 1,
  },
  {
    kind: "nginx_upstream",
    priority: 60,
    fg: [192, 132, 252],
    bg: null,
    bold: false,
    pattern: /\b(?:upstream|upstream_addr|upstream_status|upstream_cache_status)[=:\s]+[^,\s"]+/gi,
  },
  {
    kind: "nginx_timing",
    priority: 55,
    fg: [125, 211, 252],
    bg: null,
    bold: false,
    pattern: /\b(?:request_time|upstream_response_time|rt|urt)=[0-9.]+m?s?\b/gi,
  },
  {
    kind: "nginx_2xx3xx",
    priority: 50,
    fg: [134, 239, 172],
    bg: null,
    bold: true,
    pattern: /(?:HTTP\/\d(?:\.\d)?"?\s+)([23]\d{2})\b/g,
    captureGroup: 1,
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
      id: "official-nginx-highlighter",
      name: "Nginx 日志高亮",
      version: "1.0.0",
    };
  },
  highlightRow,
};
