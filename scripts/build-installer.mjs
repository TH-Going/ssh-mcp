import { execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const localKeyPath = path.join(rootDir, ".tauri-keys", "ssh-mcp.key");

const env = { ...process.env };
if (!env.TAURI_SIGNING_PRIVATE_KEY && fs.existsSync(localKeyPath)) {
  env.TAURI_SIGNING_PRIVATE_KEY = fs.readFileSync(localKeyPath, "utf8").trim();
  if (env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD === undefined) {
    env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "";
  }
  console.log("[build-installer] Loaded local updater signing key from .tauri-keys/ssh-mcp.key");
}

const rawArgs = process.argv.slice(2).filter((arg, idx) => !(idx === 0 && arg === "--"));

let explicitTarget = null;
let hasBundlesFlag = false;
for (let i = 0; i < rawArgs.length; i++) {
  const a = rawArgs[i];
  if (a === "--target" && rawArgs[i + 1]) {
    explicitTarget = rawArgs[i + 1].trim();
  } else if (a.startsWith("--target=")) {
    explicitTarget = a.slice("--target=".length).trim();
  } else if (a === "--bundles" || a === "-b" || a.startsWith("--bundles=")) {
    hasBundlesFlag = true;
  }
}

if (explicitTarget && !env.TAURI_ENV_TARGET_TRIPLE) {
  env.TAURI_ENV_TARGET_TRIPLE = explicitTarget;
}

const finalArgs = [...rawArgs];
if (!hasBundlesFlag) {
  if (process.platform === "win32") {
    finalArgs.push("--bundles", "nsis");
  } else if (process.platform === "darwin") {
    finalArgs.push("--bundles", "dmg,app");
  }
}

const extraArgs = finalArgs.join(" ");
const cmd = `pnpm tauri build${extraArgs ? ` ${extraArgs}` : ""}`;
console.log(`[build-installer] Running: ${cmd}`);
execSync(cmd, {
  cwd: rootDir,
  stdio: "inherit",
  env,
});
