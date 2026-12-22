// Vard Tier-1 Psychoscript Plugin: Danger Guard (ADR-0004)
//
// Synchronous, event-loop-free pre-send high-risk command evaluator.
// Contract:
//   checkCommand(ctx) -> { action: "allow" } | {
//       action: "block",
//       ruleId: string,
//       severity: "high" | "critical",
//       reason: string,
//       matchedText: string
//   }

const RULES = [
  {
    id: "rm-rf-critical",
    severity: "critical",
    reason: "Recursive forced file deletion targeting root, system directory, home, or wildcard",
    pattern:
      /(?:^|[;&|]\s*|(?:sudo|doas)\s+)rm\s+(?:(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|(?:--recursive|-r)\s+(?:--force|-f)|(?:--force|-f)\s+(?:--recursive|-r)))(?:\s+--no-preserve-root)?(?:\s+)(?:\/(?:\s|$|\*|etc|usr|var|boot|lib|bin|sbin|home|root|opt|srv|sys|proc|dev)|\*|~|\$HOME|\.\.?)(?:\b|\/|\s|$)/,
  },
  {
    id: "rm-rf-general",
    severity: "high",
    reason: "Recursive forced file deletion (rm -rf / rm -fr)",
    pattern:
      /(?:^|[;&|]\s*|(?:sudo|doas)\s+)rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|(?:--recursive|-r)\s+(?:--force|-f)|(?:--force|-f)\s+(?:--recursive|-r))\b/,
  },
  {
    id: "system-power",
    severity: "critical",
    reason: "System reboot, shutdown, poweroff, or halt command",
    pattern:
      /(?:^|[;&|]\s*|(?:sudo|doas)\s+)(?:reboot|shutdown|poweroff|halt|init\s+[06]|systemctl\s+(?:reboot|poweroff|halt))\b/,
  },
  {
    id: "disk-format-mkfs",
    severity: "critical",
    reason: "Filesystem formatting command (mkfs)",
    pattern: /(?:^|[;&|]\s*|(?:sudo|doas)\s+)mkfs(?:\.[a-zA-Z0-9_-]+)?\b/,
  },
  {
    id: "raw-disk-dd",
    severity: "critical",
    reason: "Raw block-device write via dd to /dev/*",
    pattern: /(?:^|[;&|]\s*|(?:sudo|doas)\s+)dd\b[^\n;|&]*\bof=\/dev\/[^\s;|&]+/,
  },
  {
    id: "sql-destructive",
    severity: "critical",
    reason: "Destructive SQL statement (DROP TABLE / DROP DATABASE / TRUNCATE TABLE)",
    pattern: /\b(?:drop\s+(?:table|database|schema)|truncate\s+table)\b/i,
  },
  {
    id: "k8s-delete-namespace",
    severity: "critical",
    reason: "Kubernetes namespace deletion (kubectl delete namespace)",
    pattern:
      /(?:^|[;&|]\s*|(?:sudo|doas)\s+)kubectl\b[^\n;|&]*\bdelete\s+(?:ns|namespace|namespaces)\b/,
  },
  {
    id: "chmod-777-root",
    severity: "critical",
    reason: "Recursive world-writable permission change on root/system path (chmod -R 777 /)",
    pattern:
      /(?:^|[;&|]\s*|(?:sudo|doas)\s+)chmod\b[^\n;|&]*(?:-R|--recursive)[^\n;|&]*\b0?777\b[^\n;|&]*\s+\/(?:\s|$|[a-zA-Z0-9_.*-])/,
  },
  {
    id: "fork-bomb",
    severity: "critical",
    reason: "Shell fork bomb detected",
    pattern: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/,
  },
  {
    id: "pipe-to-shell",
    severity: "high",
    reason: "Remote script piped directly into shell execution",
    pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/,
  },
];

function stripPromptPrefix(line, hasOsc133) {
  if (hasOsc133) {
    return line;
  }
  const match = line.match(/^[^\n$#%]{1,120}[$#%]\s+(.*)$/);
  if (match && match[1]) {
    return match[1];
  }
  return line;
}

function checkCommand(ctx) {
  if (!ctx || typeof ctx.commandLine !== "string") {
    return { action: "allow" };
  }

  // ADR-0004 Alternate-Screen Layering:
  // Enter screen-scraping pauses in Alternate Screen (vim/htop/less) unless OSC 133 passthrough
  // or per-Host strict prod mode is active. Paste and Snippet broadcasts are ALWAYS scanned.
  if (
    ctx.source === "terminal_enter" &&
    ctx.isAltScreen &&
    !ctx.osc133Passthrough &&
    !ctx.strictProdMode
  ) {
    return { action: "allow" };
  }

  const raw = ctx.commandLine.replace(/\x1b\[200~/g, "").replace(/\x1b\[201~/g, "");
  const lines = raw.split(/\r\n|\r|\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed.length === 0) {
      continue;
    }
    const candidate =
      ctx.source === "terminal_enter"
        ? stripPromptPrefix(trimmed, Boolean(ctx.osc133Passthrough))
        : trimmed;

    for (let r = 0; r < RULES.length; r += 1) {
      const rule = RULES[r];
      const m = candidate.match(rule.pattern);
      if (m) {
        return {
          action: "block",
          ruleId: rule.id,
          severity: rule.severity,
          reason: rule.reason,
          matchedText: m[0].trim(),
        };
      }
    }
  }

  return { action: "allow" };
}

module.exports = {
  metadata() {
    return {
      id: "danger-guard",
      name: "Danger Guard",
      version: "1.0.0",
    };
  },
  checkCommand,
};
