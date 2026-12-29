// Vard Official Curated Pack: Tailscale offline read-only Host inventory provider.
// Supports both native `tailscale status --json` exports and pipe-delimited lines
// (`alias|hostname|port|user|environment|group_name|tags_csv`) via ctx.config.inventory.
// Never receives Vault credentials and never writes ~/.ssh/config.

function trim(value) {
  return typeof value === "string" ? value.trim() : "";
}

function normalizeEnv(raw) {
  const v = trim(raw).toLowerCase();
  if (v === "prod" || v === "production") {
    return "prod";
  }
  if (v === "staging" || v === "stage" || v === "pre") {
    return "staging";
  }
  return "dev";
}

function pushTag(tags, value) {
  const v = trim(value);
  if (v && tags.length < 16 && tags.indexOf(v) === -1) {
    tags.push(v);
  }
}

function parseTailscaleJson(parsed, cfg) {
  const peers = [];
  if (parsed && parsed.Peer && typeof parsed.Peer === "object") {
    const keys = Object.keys(parsed.Peer);
    for (let i = 0; i < keys.length; i += 1) {
      peers.push(parsed.Peer[keys[i]]);
    }
  } else if (Array.isArray(parsed)) {
    for (let i = 0; i < parsed.length; i += 1) {
      peers.push(parsed[i]);
    }
  }
  const hosts = [];
  for (let i = 0; i < peers.length && hosts.length < 500; i += 1) {
    const peer = peers[i];
    if (!peer || typeof peer !== "object") {
      continue;
    }
    const dnsName = trim(peer.DNSName).replace(/\.$/, "");
    const firstIp =
      Array.isArray(peer.TailscaleIPs) && peer.TailscaleIPs.length > 0
        ? trim(peer.TailscaleIPs[0])
        : "";
    const hostname = firstIp || dnsName;
    if (!hostname) {
      continue;
    }
    const alias = trim(peer.HostName) || dnsName || hostname;
    const tags = ["tailscale"];
    pushTag(tags, cfg.tailnet);
    let envTag = "dev";
    if (Array.isArray(peer.Tags)) {
      for (let t = 0; t < peer.Tags.length; t += 1) {
        const rawTag = trim(peer.Tags[t]).replace(/^tag:/i, "");
        if (!rawTag) {
          continue;
        }
        const lower = rawTag.toLowerCase();
        if (lower === "prod" || lower === "production") {
          envTag = "prod";
        } else if (lower === "staging" || lower === "stage") {
          envTag = "staging";
        }
        pushTag(tags, rawTag);
      }
    }
    hosts.push({
      alias,
      hostname,
      port: 22,
      user: "root",
      environment: normalizeEnv(envTag),
      group_name: "Tailscale",
      tags,
    });
  }
  return hosts;
}

function parsePipeInventory(raw, cfg) {
  const lines = raw.split("\n");
  const hosts = [];
  for (let i = 0; i < lines.length && hosts.length < 500; i += 1) {
    const line = lines[i].trim();
    if (!line || line.charAt(0) === "#") {
      continue;
    }
    const cols = line.split("|");
    const alias = trim(cols[0]);
    const hostname = trim(cols[1]);
    if (!alias || !hostname) {
      continue;
    }
    const portNum = parseInt(trim(cols[2]) || "22", 10);
    const port = portNum >= 1 && portNum <= 65535 ? portNum : 22;
    const user = trim(cols[3]) || "root";
    const environment = normalizeEnv(cols[4] || "dev");
    const groupName = trim(cols[5]) || "Tailscale";
    const tags = ["tailscale"];
    pushTag(tags, cfg.tailnet);
    const extraTags = (trim(cols[6]) || "").split(",");
    for (let j = 0; j < extraTags.length; j += 1) {
      pushTag(tags, extraTags[j]);
    }
    hosts.push({
      alias,
      hostname,
      port,
      user,
      environment,
      group_name: groupName,
      tags,
    });
  }
  return hosts;
}

function discoverHosts(ctx) {
  const cfg = ctx && ctx.config ? ctx.config : {};
  const raw = trim(cfg.inventory);
  if (!raw) {
    return { hosts: [] };
  }
  const first = raw.charAt(0);
  if (first === "{" || first === "[") {
    try {
      const parsed = JSON.parse(raw);
      return { hosts: parseTailscaleJson(parsed, cfg) };
    } catch (_err) {
      return { hosts: [] };
    }
  }
  return { hosts: parsePipeInventory(raw, cfg) };
}

module.exports = {
  metadata() {
    return {
      id: "official-tailscale-hosts",
      name: "Tailscale 节点清单导入",
      version: "1.0.0",
    };
  },
  discoverHosts,
};
