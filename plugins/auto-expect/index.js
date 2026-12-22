// Vard Tier-1 Psychoscript Plugin: Controlled Auto-Expect (Milestone 4)
//
// Synchronous, event-loop-free, stage-gated bastion/2FA/menu auto-responder.
// Safety invariants enforced by host runtime:
//   - Inactive by default on normal logged-in shells without explicit Host binding.
//   - Bounded execution step budget (safe abort on runaway scripts).
//   - Rate-limited per (paneId, ruleId) and per paneId to prevent echo loops.
//   - Every outbound response passes through Danger Guard (cannot bypass ADR-0004).
//
// Contract:
//   matchOutputLine(ctx) -> { action: "none" } | {
//     action: "send",
//     ruleId: string,
//     response: string,
//     summary: string
//   }

const STATIC_RULES = [
  {
    id: "bastion-host-menu",
    pattern:
      /(?:select\s+bastion\s+host|please\s+select\s+(?:a\s+)?(?:bastion|jump|target)\s+(?:host|server))/i,
    response: "1\r",
    summary: "Selected default bastion host option (1)",
  },
  {
    id: "ssh-continue-connecting",
    pattern:
      /are\s+you\s+sure\s+you\s+want\s+to\s+continue\s+connecting\s*\(yes\/no(?:\/\[fingerprint\])?\)\??/i,
    response: "yes\r",
    summary: "Confirmed bastion continuation prompt (yes)",
  },
  {
    id: "bastion-2fa-method",
    pattern: /(?:choose|select)\s+(?:a\s+)?(?:2fa|mfa|verification)\s+(?:method|option)/i,
    response: "1\r",
    summary: "Selected default 2FA verification method (1)",
  },
  {
    id: "bastion-press-enter",
    pattern: /press\s+(?:enter|return)\s+to\s+continue/i,
    response: "\r",
    summary: "Confirmed bastion press-enter prompt",
  },
];

const VERIFICATION_CODE_PATTERN =
  /(?:enter\s+(?:your\s+)?(?:verification|mfa|2fa|otp|totp)\s+code|verification\s+code\s*:)/i;

function matchOutputLine(ctx) {
  if (!ctx || typeof ctx.line !== "string") {
    return { action: "none" };
  }
  if (ctx.stage === "inactive") {
    return { action: "none" };
  }
  const line = ctx.line.trim();
  if (line.length === 0) {
    return { action: "none" };
  }

  if (
    typeof ctx.totpCode === "string" &&
    ctx.totpCode.trim().length > 0 &&
    VERIFICATION_CODE_PATTERN.test(line)
  ) {
    return {
      action: "send",
      ruleId: "bastion-verification-code",
      response: ctx.totpCode.trim() + "\r",
      summary: "Submitted configured TOTP verification code",
    };
  }

  for (let i = 0; i < STATIC_RULES.length; i += 1) {
    const rule = STATIC_RULES[i];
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
      id: "auto-expect",
      name: "Controlled Auto-Expect",
      version: "1.0.0",
    };
  },
  matchOutputLine,
};
