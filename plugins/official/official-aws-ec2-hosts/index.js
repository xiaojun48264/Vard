// Vard Official Curated Pack: AWS EC2 offline read-only Host inventory provider.
// Supports both native `aws ec2 describe-instances` JSON exports and pipe-delimited lines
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

function parseAwsJson(parsed, cfg) {
  const instances = [];
  if (parsed && Array.isArray(parsed.Reservations)) {
    for (let i = 0; i < parsed.Reservations.length; i += 1) {
      const res = parsed.Reservations[i];
      if (res && Array.isArray(res.Instances)) {
        for (let j = 0; j < res.Instances.length; j += 1) {
          instances.push(res.Instances[j]);
        }
      }
    }
  } else if (parsed && Array.isArray(parsed.Instances)) {
    for (let i = 0; i < parsed.Instances.length; i += 1) {
      instances.push(parsed.Instances[i]);
    }
  } else if (Array.isArray(parsed)) {
    for (let i = 0; i < parsed.length; i += 1) {
      instances.push(parsed[i]);
    }
  }
  const hosts = [];
  for (let i = 0; i < instances.length && hosts.length < 500; i += 1) {
    const inst = instances[i];
    if (!inst || typeof inst !== "object") {
      continue;
    }
    const hostname =
      trim(inst.PublicIpAddress) ||
      trim(inst.PrivateIpAddress) ||
      trim(inst.PublicDnsName) ||
      trim(inst.PrivateDnsName);
    if (!hostname) {
      continue;
    }
    let nameTag = "";
    let envTag = "";
    const tags = ["aws-ec2"];
    pushTag(tags, cfg.region);
    if (inst.Placement && trim(inst.Placement.AvailabilityZone)) {
      pushTag(tags, inst.Placement.AvailabilityZone);
    }
    if (Array.isArray(inst.Tags)) {
      for (let t = 0; t < inst.Tags.length; t += 1) {
        const entry = inst.Tags[t];
        if (!entry) {
          continue;
        }
        const k = trim(entry.Key).toLowerCase();
        const v = trim(entry.Value);
        if (k === "name" && v) {
          nameTag = v;
        } else if ((k === "environment" || k === "env") && v) {
          envTag = v;
        } else if (v) {
          pushTag(tags, v);
        }
      }
    }
    const alias = nameTag || trim(inst.InstanceId) || hostname;
    hosts.push({
      alias,
      hostname,
      port: 22,
      user: "ec2-user",
      environment: normalizeEnv(envTag),
      group_name: "AWS EC2",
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
    const user = trim(cols[3]) || "ec2-user";
    const environment = normalizeEnv(cols[4] || "dev");
    const groupName = trim(cols[5]) || "AWS EC2";
    const tags = ["aws-ec2"];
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
      return { hosts: parseAwsJson(parsed, cfg) };
    } catch (_err) {
      return { hosts: [] };
    }
  }
  return { hosts: parsePipeInventory(raw, cfg) };
}

module.exports = {
  metadata() {
    return {
      id: "official-aws-ec2-hosts",
      name: "AWS EC2 清单导入",
      version: "1.0.0",
    };
  },
  discoverHosts,
};
