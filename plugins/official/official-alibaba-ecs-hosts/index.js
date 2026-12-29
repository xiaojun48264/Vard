// Vard Official Curated Pack: Alibaba Cloud ECS offline read-only Host inventory provider.
// Supports both native `aliyun ecs DescribeInstances` JSON exports and pipe-delimited lines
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

function firstIp(holder) {
  if (!holder) {
    return "";
  }
  if (Array.isArray(holder.IpAddress) && holder.IpAddress.length > 0) {
    return trim(holder.IpAddress[0]);
  }
  if (typeof holder.IpAddress === "string") {
    return trim(holder.IpAddress);
  }
  return "";
}

function parseAlibabaJson(parsed, cfg) {
  let list = [];
  if (parsed && parsed.Instances && Array.isArray(parsed.Instances.Instance)) {
    list = parsed.Instances.Instance;
  } else if (parsed && Array.isArray(parsed.Instances)) {
    list = parsed.Instances;
  } else if (Array.isArray(parsed)) {
    list = parsed;
  }
  const hosts = [];
  for (let i = 0; i < list.length && hosts.length < 500; i += 1) {
    const inst = list[i];
    if (!inst || typeof inst !== "object") {
      continue;
    }
    const vpcPrivate = inst.VpcAttributes ? firstIp(inst.VpcAttributes.PrivateIpAddress) : "";
    const hostname =
      firstIp(inst.PublicIpAddress) ||
      firstIp(inst.EipAddress) ||
      vpcPrivate ||
      firstIp(inst.InnerIpAddress) ||
      trim(inst.HostName);
    if (!hostname) {
      continue;
    }
    let envTag = "";
    const tags = ["alibaba-ecs"];
    pushTag(tags, cfg.region);
    pushTag(tags, inst.RegionId);
    pushTag(tags, inst.ZoneId);
    const rawTags = inst.Tags && Array.isArray(inst.Tags.Tag) ? inst.Tags.Tag : [];
    for (let t = 0; t < rawTags.length; t += 1) {
      const entry = rawTags[t];
      if (!entry) {
        continue;
      }
      const k = trim(entry.TagKey || entry.Key).toLowerCase();
      const v = trim(entry.TagValue || entry.Value);
      if ((k === "environment" || k === "env") && v) {
        envTag = v;
      } else if (v) {
        pushTag(tags, v);
      }
    }
    const alias = trim(inst.InstanceName) || trim(inst.HostName) || trim(inst.InstanceId) || hostname;
    hosts.push({
      alias,
      hostname,
      port: 22,
      user: "root",
      environment: normalizeEnv(envTag),
      group_name: "阿里云 ECS",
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
    const groupName = trim(cols[5]) || "阿里云 ECS";
    const tags = ["alibaba-ecs"];
    pushTag(tags, cfg.region);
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
      return { hosts: parseAlibabaJson(parsed, cfg) };
    } catch (_err) {
      return { hosts: [] };
    }
  }
  return { hosts: parsePipeInventory(raw, cfg) };
}

module.exports = {
  metadata() {
    return {
      id: "official-alibaba-ecs-hosts",
      name: "阿里云 ECS 清单导入",
      version: "1.0.0",
    };
  },
  discoverHosts,
};
