// Vard Official Curated Pack: JumpServer bastion auto-expect template.
// Bounded static rule table, stage-gated, rate-limited by the host runtime, and every response
// still passes through Danger Guard. Never answers OpenSSH host-key TOFU prompts.

const RULES = [
  {
    id: "jumpserver-select-asset",
    pattern:
      /(?:jumpserver|堡垒机)[^\n]*(?:select|choose|选择)[^\n]*(?:asset|host|资产|主机)|(?:请|please)\s*选择[^\n]*(?:资产|主机)/i,
    response: "1\r",
    summary: "选择 JumpServer 默认资产选项 (1)",
  },
  {
    id: "jumpserver-select-protocol",
    pattern: /(?:select|choose)\s+(?:a\s+)?(?:protocol|login\s+type|account)|请选择(?:协议|登录方式)/i,
    response: "1\r",
    summary: "选择 JumpServer 默认协议/账号选项 (1)",
  },
  {
    id: "jumpserver-confirm",
    pattern: /press\s+(?:enter|return)\s+to\s+(?:continue|confirm)|按(?:回车|Enter)(?:继续|确认)/i,
    response: "\r",
    summary: "确认 JumpServer 继续提示",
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
      id: "official-jumpserver-auto-expect",
      name: "JumpServer 堡垒机应答模板",
      version: "1.0.0",
    };
  },
  matchOutputLine,
};
