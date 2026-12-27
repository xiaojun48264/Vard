// Vard Official Curated Pack: Alibaba Cloud ECS read-only Host discovery template.
// Reads a credential-free inventory from ctx.config.inventory (one host per line:
// alias|hostname|port|user|environment|group_name|tags_csv) and projects read-only Host entries.
// Never receives Vault credentials and never writes ~/.ssh/config.

function trim(value) {
  return typeof value === "string" ? value.trim() : "";
}

function parseInventory(ctx, providerTag, defaultUser, defaultGroup) {
  const cfg = ctx && ctx.config ? ctx.config : {};
  const raw = trim(cfg.inventory);
  if (!raw) {
    return [];
  }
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
    const user = trim(cols[3]) || defaultUser;
    const envRaw = (trim(cols[4]) || "dev").toLowerCase();
    const environment =
      envRaw === "prod" || envRaw === "production"
        ? "prod"
        : envRaw === "staging" || envRaw === "stage"
          ? "staging"
          : "dev";
    const groupName = trim(cols[5]) || defaultGroup;
    const tags = [providerTag];
    if (trim(cfg.region)) {
      tags.push(trim(cfg.region));
    }
    const extraTags = (trim(cols[6]) || "").split(",");
    for (let j = 0; j < extraTags.length && tags.length < 16; j += 1) {
      const tag = extraTags[j].trim();
      if (tag) {
        tags.push(tag);
      }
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
  return { hosts: parseInventory(ctx, "alibaba-ecs", "root", "阿里云 ECS") };
}

module.exports = {
  metadata() {
    return {
      id: "official-alibaba-ecs-hosts",
      name: "阿里云 ECS 主机发现",
      version: "1.0.0",
    };
  },
  discoverHosts,
};
