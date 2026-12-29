// Vard Official Curated Pack: Teleport bastion auto-expect template.
// Bounded static rule table, stage-gated, rate-limited by the host runtime, and every response
// still passes through Danger Guard. Never answers OpenSSH host-key TOFU prompts.

const RULES = [
  {
    id: "teleport-select-cluster",
    pattern:
      /(?:teleport|tsh)[^\n]*(?:select|choose)[^\n]*cluster|(?:select|choose)\s+(?:a\s+)?(?:teleport\s+)?cluster|选择[^\n]*集群/i,
    response: "1\r",
    summary: "选择 Teleport 默认集群选项 (1)",
  },
  {
    id: "teleport-select-role",
    pattern: /(?:select|choose)\s+(?:a\s+)?(?:role|login|user)|选择(?:角色|登录用户)/i,
    response: "1\r",
    summary: "选择 Teleport 默认角色选项 (1)",
  },
  {
    id: "teleport-confirm",
    pattern: /press\s+(?:enter|return)\s+to\s+(?:continue|confirm)|按(?:回车|Enter)(?:继续|确认)/i,
    response: "\r",
    summary: "确认 Teleport 继续提示",
  },
];

function matchOutputLine(ctx) {
  if (!ctx || typeof ctx.line !== "string" || ctx.stage === "inactive") {
    return { action: "none" };
  }
  const line = ctx.line.trim();
  if (line.length === 0) {
    return { action: "none" };
  }
  for (let i = 0; i < RULES.length; i += 1) {
    const rule = RULES[i];
    if (rule.pattern.test(line)) {
      return {
        action: "send",
        ruleId: rule.id,
        response: rule.response,
        summary: rule.summary,
      };
    }
  }
  return { action: "none" };
}

module.exports = {
  metadata() {
    return {
      id: "official-teleport-auto-expect",
      name: "Teleport 堡垒机应答模板",
      version: "1.0.0",
    };
  },
  matchOutputLine,
};
