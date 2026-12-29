// Vard Official Curated Pack: Kubernetes Nodes offline read-only Host inventory provider.
// Supports both native `kubectl get nodes -o json` exports and pipe-delimited lines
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

function parseK8sJson(parsed, cfg) {
  let items = [];
  if (parsed && Array.isArray(parsed.items)) {
    items = parsed.items;
  } else if (Array.isArray(parsed)) {
    items = parsed;
  } else if (parsed && parsed.metadata) {
    items = [parsed];
  }
  const hosts = [];
  for (let i = 0; i < items.length && hosts.length < 500; i += 1) {
    const node = items[i];
    if (!node || typeof node !== "object") {
      continue;
    }
    const meta = node.metadata || {};
    const labels = meta.labels || {};
    let internalIp = "";
    let externalIp = "";
    let hostAddr = "";
    const addrs = node.status && Array.isArray(node.status.addresses) ? node.status.addresses : [];
    for (let a = 0; a < addrs.length; a += 1) {
      const addr = addrs[a];
      if (!addr) {
        continue;
      }
      const kind = trim(addr.type);
      const val = trim(addr.address);
      if (kind === "InternalIP" && val && !internalIp) {
        internalIp = val;
      } else if (kind === "ExternalIP" && val && !externalIp) {
        externalIp = val;
      } else if (kind === "Hostname" && val && !hostAddr) {
        hostAddr = val;
      }
    }
    const hostname = internalIp || externalIp || hostAddr || trim(meta.name);
    const alias = trim(meta.name) || hostname;
    if (!alias || !hostname) {
      continue;
    }
    const envRaw =
      trim(labels.environment) ||
      trim(labels.env) ||
      trim(labels["vard.environment"]) ||
      "dev";
    const tags = ["k8s-node"];
    pushTag(tags, cfg.cluster);
    pushTag(tags, labels["topology.kubernetes.io/zone"]);
    pushTag(tags, labels["node.kubernetes.io/instance-type"]);
    hosts.push({
      alias,
      hostname,
      port: 22,
      user: "root",
      environment: normalizeEnv(envRaw),
      group_name: "Kubernetes 节点",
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
    const groupName = trim(cols[5]) || "Kubernetes 节点";
    const tags = ["k8s-node"];
    pushTag(tags, cfg.cluster);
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
      return { hosts: parseK8sJson(parsed, cfg) };
    } catch (_err) {
      return { hosts: [] };
    }
  }
  return { hosts: parsePipeInventory(raw, cfg) };
}

module.exports = {
  metadata() {
    return {
      id: "official-k8s-nodes-hosts",
      name: "Kubernetes 节点清单导入",
      version: "1.0.0",
    };
  },
  discoverHosts,
};
