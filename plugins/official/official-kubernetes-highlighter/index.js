// Vard Official Curated Pack: Kubernetes log highlighter.
// Contract: highlightRow(ctx) -> Array<{startCol,endCol,fg?,bg?,bold?,kind}>.

const RULES = [
  {
    kind: "k8s_warning",
    priority: 100,
    fg: [251, 191, 36],
    bg: [120, 53, 15],
    bold: true,
    pattern: /\b(?:Warning|BackOff|CrashLoopBackOff|OOMKilled|Evicted|Killing|FailedScheduling|Unhealthy|Failed)\b/g,
  },
  {
    kind: "k8s_normal",
    priority: 90,
    fg: [134, 239, 172],
    bg: null,
    bold: true,
    pattern: /\b(?:Normal|Scheduled|Pulled|Created|Started|Succeeded)\b/g,
  },
  {
    kind: "k8s_resource",
    priority: 80,
    fg: [56, 189, 248],
    bg: null,
    bold: true,
    pattern: /\b(?:pod|node|deployment|replicaset|statefulset|daemonset|service|ingress|job|cronjob|configmap|secret)\/[a-z0-9][a-z0-9.-]*/gi,
  },
  {
    kind: "k8s_namespace",
    priority: 70,
    fg: [192, 132, 252],
    bg: null,
    bold: false,
    pattern: /\b(?:namespace|ns)[=:\/]\s*[a-z0-9][a-z0-9-]*/gi,
  },
  {
    kind: "k8s_container",
    priority: 60,
    fg: [147, 197, 253],
    bg: null,
    bold: false,
    pattern: /\bcontainer[=:\s]+[a-z0-9][a-z0-9-]*/gi,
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
      id: "official-kubernetes-highlighter",
      name: "Kubernetes 日志高亮",
      version: "1.0.0",
    };
  },
  highlightRow,
};
