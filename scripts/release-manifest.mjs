#!/usr/bin/env node
/**
 * Vard release manifest generator and Ed25519 signer/verifier.
 *
 * Zero external dependencies (Node.js built-in `node:crypto`, `node:fs`, `node:path`).
 *
 * Subcommands:
 *   keygen   Generate an Ed25519 keypair (PKCS#8 PEM private key + SPKI PEM / raw base64 public key)
 *   generate Scan release assets, verify SHA-256 digests, and emit canonical `latest.json`
 *   sign     Sign exact `latest.json` bytes into standard base64 64-byte raw signature (`latest.json.sig`)
 *   verify   Verify `latest.json.sig` (and optionally local asset digests) against an Ed25519 public key
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SCHEMA_VERSION = 1;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

const TARGET_SPECS = [
  {
    id: "linux-x86_64",
    runtime: (v) => `vard-${v}-linux-x86_64-runtime.zip`,
    installers: (v) => [
      `vard_${v}_amd64.deb`,
      `vard-${v}-linux-x86_64.AppImage`,
      `vard-${v}-linux-x86_64.tar.gz`,
    ],
  },
  {
    id: "macos-arm64",
    runtime: (v) => `vard-${v}-macos-arm64-runtime.zip`,
    installers: (v) => [
      `vard-${v}-macos-arm64.dmg`,
      `vard-${v}-macos-arm64.tar.gz`,
    ],
  },
  {
    id: "windows-x86_64",
    runtime: (v) => `vard-${v}-windows-x86_64-runtime.zip`,
    installers: (v) => [
      `vard-${v}-windows-x86_64-setup.exe`,
      `vard-${v}-windows-x86_64.zip`,
    ],
  },
];

function fail(message) {
  console.error(`Error: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  const options = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        options[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next === undefined || next.startsWith("--")) {
          options[key] = true;
        } else {
          options[key] = next;
          i += 1;
        }
      }
    } else {
      positionals.push(arg);
    }
  }
  return { options, positionals };
}

function normalizeVersion(raw) {
  const v = String(raw || "").trim().replace(/^[vV]/, "");
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(v)) {
    fail(`invalid semver version: "${raw}"`);
  }
  return v;
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function parseSha256Sums(filePath) {
  const map = new Map();
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match) {
      fail(`malformed line in checksums file ${filePath}: "${line}"`);
    }
    const digest = match[1].toLowerCase();
    const filename = path.basename(match[2].trim());
    map.set(filename, digest);
  }
  return map;
}

function decodePrivateKey(rawInput) {
  const text = String(rawInput || "").trim();
  if (!text) {
    fail("Ed25519 private key input is empty");
  }
  if (text.includes("BEGIN PRIVATE KEY") || text.includes("BEGIN ENCRYPTED PRIVATE KEY")) {
    return crypto.createPrivateKey({ key: text, format: "pem" });
  }
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    const der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(text, "hex")]);
    return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }
  const decoded = Buffer.from(text.replace(/\s+/g, ""), "base64");
  const asUtf8 = decoded.toString("utf8");
  if (asUtf8.includes("BEGIN PRIVATE KEY")) {
    return crypto.createPrivateKey({ key: asUtf8, format: "pem" });
  }
  if (decoded.length === 32) {
    const der = Buffer.concat([ED25519_PKCS8_PREFIX, decoded]);
    return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }
  if (decoded.length === 48 && decoded.subarray(0, 16).equals(ED25519_PKCS8_PREFIX)) {
    return crypto.createPrivateKey({ key: decoded, format: "der", type: "pkcs8" });
  }
  fail("unsupported Ed25519 private key format (expected PKCS#8 PEM, base64 PKCS#8 PEM/DER, or 32-byte seed)");
}

function decodePublicKey(rawInput) {
  const text = String(rawInput || "").trim();
  if (!text) {
    fail("Ed25519 public key input is empty");
  }
  if (text.includes("BEGIN PUBLIC KEY")) {
    return crypto.createPublicKey({ key: text, format: "pem" });
  }
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(text, "hex")]);
    return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  }
  const decoded = Buffer.from(text.replace(/\s+/g, ""), "base64");
  const asUtf8 = decoded.toString("utf8");
  if (asUtf8.includes("BEGIN PUBLIC KEY")) {
    return crypto.createPublicKey({ key: asUtf8, format: "pem" });
  }
  if (decoded.length === 32) {
    const der = Buffer.concat([ED25519_SPKI_PREFIX, decoded]);
    return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
  }
  if (decoded.length === 44 && decoded.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    return crypto.createPublicKey({ key: decoded, format: "der", type: "spki" });
  }
  fail("unsupported Ed25519 public key format (expected SPKI PEM, base64 SPKI PEM/DER, or raw 32-byte base64/hex)");
}

function exportRawPublicKey(publicKey) {
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  if (spkiDer.length !== 44 || !spkiDer.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    fail("unexpected Ed25519 SPKI DER layout");
  }
  return spkiDer.subarray(12);
}

function cmdKeygen(options) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  const rawPub = exportRawPublicKey(publicKey);
  const publicKeyBase64 = rawPub.toString("base64");
  const publicKeyHex = rawPub.toString("hex");

  if (options["out-private"]) {
    fs.mkdirSync(path.dirname(path.resolve(options["out-private"])), { recursive: true });
    fs.writeFileSync(options["out-private"], privateKeyPem, { encoding: "utf8", mode: 0o600 });
  }
  if (options["out-public"]) {
    fs.mkdirSync(path.dirname(path.resolve(options["out-public"])), { recursive: true });
    fs.writeFileSync(options["out-public"], publicKeyPem, "utf8");
  }
  if (options["out-public-raw"]) {
    fs.mkdirSync(path.dirname(path.resolve(options["out-public-raw"])), { recursive: true });
    fs.writeFileSync(options["out-public-raw"], `${publicKeyBase64}\n`, "utf8");
  }

  if (options.json) {
    console.log(
      JSON.stringify(
        {
          privateKeyPem,
          publicKeyPem,
          publicKeyBase64,
          publicKeyHex,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (options["out-private"] || options["out-public"] || options["out-public-raw"]) {
    console.log("Generated Ed25519 update signing keypair:");
    if (options["out-private"]) console.log(`  Private key (PKCS#8 PEM): ${options["out-private"]}`);
    if (options["out-public"]) console.log(`  Public key (SPKI PEM):    ${options["out-public"]}`);
    if (options["out-public-raw"]) console.log(`  Public key (raw base64):  ${options["out-public-raw"]}`);
    console.log(`  Raw 32-byte public key (base64): ${publicKeyBase64}`);
    console.log(`  Raw 32-byte public key (hex):    ${publicKeyHex}`);
  } else {
    console.log("# Store PRIVATE KEY in GitHub Actions secret: VARD_UPDATE_SIGNING_KEY");
    process.stdout.write(privateKeyPem);
    console.log("# Public key (SPKI PEM)");
    process.stdout.write(publicKeyPem);
    console.log(`# Raw 32-byte public key (base64, for Rust client embedding): ${publicKeyBase64}`);
    console.log(`# Raw 32-byte public key (hex): ${publicKeyHex}`);
  }
}

function cmdGenerate(options) {
  const assetsDir = options["assets-dir"];
  if (!assetsDir || typeof assetsDir !== "string") {
    fail("generate requires --assets-dir <dir>");
  }
  if (!fs.existsSync(assetsDir) || !fs.statSync(assetsDir).isDirectory()) {
    fail(`assets directory does not exist: ${assetsDir}`);
  }
  const version = normalizeVersion(options.version);
  const baseUrlRaw = options["base-url"];
  if (!baseUrlRaw || typeof baseUrlRaw !== "string") {
    fail("generate requires --base-url <url>");
  }
  const baseUrl = baseUrlRaw.replace(/\/+$/, "");

  const channel = options.channel
    ? String(options.channel).trim().toLowerCase()
    : version.includes("-")
      ? "beta"
      : "stable";
  if (channel !== "stable" && channel !== "beta") {
    fail(`invalid --channel "${channel}" (expected "stable" or "beta")`);
  }

  const minLauncherVersion = normalizeVersion(options["min-launcher-version"] || "0.1.0");
  const publishedAt =
    typeof options["published-at"] === "string" && options["published-at"].trim()
      ? options["published-at"].trim()
      : new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

  let releaseNotesMd = "";
  if (typeof options["release-notes-file"] === "string") {
    releaseNotesMd = fs.readFileSync(options["release-notes-file"], "utf8");
  } else if (typeof options["release-notes"] === "string") {
    releaseNotesMd = options["release-notes"];
  }

  let checksums = null;
  if (!options["no-checksums"]) {
    const checksumsPath =
      typeof options.checksums === "string"
        ? options.checksums
        : path.join(assetsDir, "SHA256SUMS.txt");
    if (fs.existsSync(checksumsPath)) {
      checksums = parseSha256Sums(checksumsPath);
    } else if (typeof options.checksums === "string") {
      fail(`checksums file not found: ${checksumsPath}`);
    }
  }

  const verifyAgainstChecksums = (filename, computedSha) => {
    if (!checksums) return;
    const expected = checksums.get(filename);
    if (!expected) {
      fail(`asset "${filename}" is missing from SHA256SUMS.txt`);
    }
    if (expected !== computedSha) {
      fail(
        `SHA-256 mismatch for "${filename}": computed ${computedSha}, SHA256SUMS.txt has ${expected}`,
      );
    }
  };

  const targets = {};
  const missingTargets = [];

  for (const spec of TARGET_SPECS) {
    const runtimeName = spec.runtime(version);
    const runtimePath = path.join(assetsDir, runtimeName);
    const hasRuntime = fs.existsSync(runtimePath) && fs.statSync(runtimePath).isFile();

    let installerName = null;
    let installerPath = null;
    for (const candidate of spec.installers(version)) {
      const full = path.join(assetsDir, candidate);
      if (fs.existsSync(full) && fs.statSync(full).isFile()) {
        installerName = candidate;
        installerPath = full;
        break;
      }
    }

    if (!hasRuntime && !installerName) {
      missingTargets.push(spec.id);
      continue;
    }

    let installerUrl;
    let installerSha;
    if (installerName && installerPath) {
      installerSha = sha256File(installerPath);
      verifyAgainstChecksums(installerName, installerSha);
      installerUrl = `${baseUrl}/${installerName}`;
    }

    if (hasRuntime) {
      const payloadSha = sha256File(runtimePath);
      const payloadSize = fs.statSync(runtimePath).size;
      if (payloadSize <= 0) {
        fail(`runtime payload "${runtimeName}" is empty`);
      }
      verifyAgainstChecksums(runtimeName, payloadSha);
      const entry = {
        payload_url: `${baseUrl}/${runtimeName}`,
        payload_sha256: payloadSha,
        payload_size: payloadSize,
      };
      if (installerUrl && installerSha) {
        entry.installer_url = installerUrl;
        entry.installer_sha256 = installerSha;
      }
      entry.update_kind = "thin-runtime";
      targets[spec.id] = entry;
    } else {
      const payloadSize = fs.statSync(installerPath).size;
      if (payloadSize <= 0) {
        fail(`installer asset "${installerName}" is empty`);
      }
      targets[spec.id] = {
        payload_url: installerUrl,
        payload_sha256: installerSha,
        payload_size: payloadSize,
        installer_url: installerUrl,
        installer_sha256: installerSha,
        update_kind: "installer",
      };
    }
  }

  const foundCount = Object.keys(targets).length;
  if (foundCount === 0) {
    fail(`no matching release assets found for version ${version} in ${assetsDir}`);
  }
  if (options["require-all-targets"] && missingTargets.length > 0) {
    fail(`missing required target assets for: ${missingTargets.join(", ")}`);
  }

  const manifest = {
    schema_version: SCHEMA_VERSION,
    version,
    channel,
    published_at: publishedAt,
    release_notes_md: releaseNotesMd,
    min_launcher_version: minLauncherVersion,
    targets,
  };

  const outPath = typeof options.out === "string" ? options.out : path.join(assetsDir, "latest.json");
  fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  console.log(
    `[OK] Generated ${outPath} (version=${version}, channel=${channel}, targets=${Object.keys(targets).join(",")})`,
  );
}

function cmdSign(options) {
  const inputPath = options.input;
  if (!inputPath || typeof inputPath !== "string") {
    fail("sign requires --input <latest.json>");
  }
  if (!fs.existsSync(inputPath)) {
    fail(`manifest file not found: ${inputPath}`);
  }

  let keyRaw;
  if (typeof options["key-file"] === "string") {
    keyRaw = fs.readFileSync(options["key-file"], "utf8");
  } else {
    const envName = typeof options["key-env"] === "string" ? options["key-env"] : "VARD_UPDATE_SIGNING_KEY";
    keyRaw = process.env[envName];
    if (!keyRaw) {
      fail(`signing key not found in environment variable ${envName} (or pass --key-file)`);
    }
  }

  const privateKey = decodePrivateKey(keyRaw);
  const payloadBytes = fs.readFileSync(inputPath);
  const sigBytes = crypto.sign(null, payloadBytes, privateKey);
  if (sigBytes.length !== 64) {
    fail(`unexpected Ed25519 signature length: ${sigBytes.length}`);
  }

  // Self-verify against derived public key before writing output.
  const derivedPub = crypto.createPublicKey(privateKey);
  if (!crypto.verify(null, payloadBytes, derivedPub, sigBytes)) {
    fail("internal self-verification of generated Ed25519 signature failed");
  }

  const outputPath = typeof options.output === "string" ? options.output : `${inputPath}.sig`;
  fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
  fs.writeFileSync(outputPath, `${sigBytes.toString("base64")}\n`, "utf8");
  console.log(`[OK] Signed ${inputPath} -> ${outputPath} (64-byte Ed25519 signature)`);
}

function cmdVerify(options) {
  const inputPath = options.input;
  if (!inputPath || typeof inputPath !== "string") {
    fail("verify requires --input <latest.json>");
  }
  const sigPath = typeof options.signature === "string" ? options.signature : `${inputPath}.sig`;
  if (!fs.existsSync(inputPath)) {
    fail(`manifest file not found: ${inputPath}`);
  }
  if (!fs.existsSync(sigPath)) {
    fail(`signature file not found: ${sigPath}`);
  }

  let pubRaw;
  if (typeof options["public-key"] === "string") {
    pubRaw = options["public-key"];
  } else if (typeof options["public-key-file"] === "string") {
    pubRaw = fs.readFileSync(options["public-key-file"], "utf8");
  } else {
    const envName =
      typeof options["public-key-env"] === "string"
        ? options["public-key-env"]
        : "VARD_UPDATE_PUBLIC_KEY";
    pubRaw = process.env[envName];
    if (!pubRaw) {
      fail(`public key not provided (use --public-key, --public-key-file, or env ${envName})`);
    }
  }

  const publicKey = decodePublicKey(pubRaw);
  const payloadBytes = fs.readFileSync(inputPath);
  const sigText = fs.readFileSync(sigPath, "utf8").trim();
  const sigBytes = Buffer.from(sigText, "base64");
  if (sigBytes.length !== 64 || sigBytes.toString("base64") !== sigText) {
    fail(`signature file ${sigPath} does not contain a valid base64-encoded 64-byte Ed25519 signature`);
  }

  const ok = crypto.verify(null, payloadBytes, publicKey, sigBytes);
  if (!ok) {
    fail(`Ed25519 signature verification FAILED for ${inputPath}`);
  }

  const manifest = JSON.parse(payloadBytes.toString("utf8"));
  if (manifest.schema_version !== SCHEMA_VERSION) {
    fail(`unsupported schema_version ${manifest.schema_version} (expected ${SCHEMA_VERSION})`);
  }
  normalizeVersion(manifest.version);
  normalizeVersion(manifest.min_launcher_version);

  if (typeof options["assets-dir"] === "string") {
    const assetsDir = options["assets-dir"];
    for (const [targetId, entry] of Object.entries(manifest.targets || {})) {
      const payloadFile = path.basename(new URL(entry.payload_url).pathname);
      const payloadFull = path.join(assetsDir, payloadFile);
      if (!fs.existsSync(payloadFull)) {
        fail(`target ${targetId}: payload asset missing at ${payloadFull}`);
      }
      const actualSha = sha256File(payloadFull);
      const actualSize = fs.statSync(payloadFull).size;
      if (actualSha !== entry.payload_sha256) {
        fail(`target ${targetId}: payload_sha256 mismatch for ${payloadFile}`);
      }
      if (actualSize !== entry.payload_size) {
        fail(`target ${targetId}: payload_size mismatch for ${payloadFile}`);
      }
      if (entry.installer_url && entry.installer_sha256) {
        const instFile = path.basename(new URL(entry.installer_url).pathname);
        const instFull = path.join(assetsDir, instFile);
        if (!fs.existsSync(instFull)) {
          fail(`target ${targetId}: installer asset missing at ${instFull}`);
        }
        const actualInstSha = sha256File(instFull);
        if (actualInstSha !== entry.installer_sha256) {
          fail(`target ${targetId}: installer_sha256 mismatch for ${instFile}`);
        }
      }
    }
  }

  console.log(
    `[OK] Verified Ed25519 signature for ${inputPath} (version=${manifest.version}, targets=${Object.keys(manifest.targets || {}).join(",")})`,
  );
}

function usage() {
  console.log(`Usage:
  node scripts/release-manifest.mjs keygen [--out-private <path>] [--out-public <path>] [--out-public-raw <path>] [--json]
  node scripts/release-manifest.mjs generate --assets-dir <dir> --version <ver> --base-url <url> [--channel stable|beta] [--min-launcher-version <ver>] [--published-at <iso8601>] [--release-notes <md> | --release-notes-file <path>] [--checksums <path>] [--require-all-targets] [--out <path>]
  node scripts/release-manifest.mjs sign --input <latest.json> [--output <latest.json.sig>] [--key-file <path> | --key-env <VAR>]
  node scripts/release-manifest.mjs verify --input <latest.json> [--signature <latest.json.sig>] [--public-key <val> | --public-key-file <path> | --public-key-env <VAR>] [--assets-dir <dir>]`);
}

const [subcommand, ...rest] = process.argv.slice(2);
const { options } = parseArgs(rest);

switch (subcommand) {
  case "keygen":
    cmdKeygen(options);
    break;
  case "generate":
    cmdGenerate(options);
    break;
  case "sign":
    cmdSign(options);
    break;
  case "verify":
    cmdVerify(options);
    break;
  case "-h":
  case "--help":
  case undefined:
    usage();
    process.exit(subcommand ? 0 : 1);
    break;
  default:
    fail(`unknown subcommand "${subcommand}"`);
}
