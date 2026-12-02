import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { stageReleaseArtifacts } from "./stage-release-artifacts.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function parseFlag(argv, flag) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === flag && argv[i + 1]) {
      return argv[i + 1].trim();
    }
    if (argv[i].startsWith(`${flag}=`)) {
      return argv[i].slice(flag.length + 1).trim();
    }
  }
  return null;
}

function collectManifests(rootSearchDir) {
  const found = [];
  function walk(dir) {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && entry.name === "platform-manifest.json") {
        found.push(full);
      }
    }
  }
  walk(rootSearchDir);
  return found.sort();
}

const argv = process.argv.slice(2);
const artifactsDirFlag = parseFlag(argv, "--artifacts-dir");
const dryRun = argv.includes("--dry-run");

const tauriConf = JSON.parse(
  fs.readFileSync(path.join(rootDir, "src-tauri", "tauri.conf.json"), "utf8"),
);
const version = tauriConf.version;
const repo = process.env.GITHUB_REPOSITORY || "TH-Going/ssh-mcp";
const refType = process.env.GITHUB_REF_TYPE || "";
const refName = process.env.GITHUB_REF_NAME || "";
const tag = refType === "tag" && refName ? refName : version;

let searchDir;
if (artifactsDirFlag) {
  searchDir = path.resolve(artifactsDirFlag);
} else {
  const { stageDir } = stageReleaseArtifacts();
  searchDir = stageDir;
}

const manifestFiles = collectManifests(searchDir);
if (manifestFiles.length === 0) {
  throw new Error(`未在 ${searchDir} 下找到任何 platform-manifest.json`);
}

const outDir = path.join(rootDir, "target", "release-upload");
fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

const uploadPaths = [];
const platforms = {};
const installers = {};

for (const manifestPath of manifestFiles) {
  const stageDir = path.dirname(manifestPath);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  if (manifest.installerAsset) {
    installers[manifest.stageKey] = manifest.installerAsset;
  }

  for (const assetName of manifest.assets || []) {
    const src = path.join(stageDir, assetName);
    if (!fs.existsSync(src)) {
      throw new Error(`Manifest references missing asset: ${src}`);
    }
    const dst = path.join(outDir, assetName);
    fs.copyFileSync(src, dst);
    if (!uploadPaths.includes(dst)) {
      uploadPaths.push(dst);
    }
  }

  for (const [platformKey, entry] of Object.entries(manifest.updaterPlatforms || {})) {
    const downloadUrl = `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${entry.file}`;
    platforms[platformKey] = {
      signature: entry.signature,
      url: downloadUrl,
    };
  }
}

const latestJsonPath = path.join(outDir, "latest.json");
const latestManifest = {
  version,
  notes: `服务器控制台 v${version}`,
  pub_date: new Date().toISOString(),
  platforms,
};

fs.writeFileSync(latestJsonPath, JSON.stringify(latestManifest, null, 2) + "\n", "utf8");
uploadPaths.push(latestJsonPath);

console.log(
  "[publish-release] Generated latest.json:\n" + fs.readFileSync(latestJsonPath, "utf8"),
);

const noteLines = [`### 下载与安装`];
if (installers["windows-x86_64"]) {
  noteLines.push(
    `- **Windows (x64)**：下载 **\`${installers["windows-x86_64"]}\`**（默认简体中文安装界面，无需管理员权限）。`,
  );
}
if (installers["darwin-aarch64"]) {
  noteLines.push(
    `- **macOS (Apple Silicon / M 系列芯片)**：下载 **\`${installers["darwin-aarch64"]}\`**，拖入「应用程序」文件夹。`,
  );
}
if (installers["darwin-x86_64"]) {
  noteLines.push(
    `- **macOS (Intel 芯片)**：下载 **\`${installers["darwin-x86_64"]}\`**，拖入「应用程序」文件夹。`,
  );
}
if (installers["darwin-aarch64"] || installers["darwin-x86_64"]) {
  noteLines.push(
    `- **macOS 首次启动提示**：当前 macOS 版本采用自签名打包，如遇系统提示“无法验证开发者”或“已损坏”，请在终端执行一次：\`xattr -cr /Applications/服务器控制台.app\` 后即可正常打开。`,
  );
}
noteLines.push(
  `- **在线升级**：已安装客户端可在 **「设置 -> 版本更新」** 中自动检查并一键升级。`,
);

const releaseTitle = `服务器控制台 v${version}`;
const releaseNotes = noteLines.join("\n");

if (dryRun) {
  console.log("[publish-release] Dry run enabled. Release notes preview:\n" + releaseNotes);
  console.log("[publish-release] Files staged for upload:\n" + uploadPaths.join("\n"));
  process.exit(0);
}

const ghEnv = { ...process.env };
let releaseExists = false;
try {
  execFileSync("gh", ["release", "view", tag, "--repo", repo], {
    stdio: "ignore",
    env: ghEnv,
  });
  releaseExists = true;
} catch {
  releaseExists = false;
}

if (!releaseExists) {
  execFileSync(
    "gh",
    [
      "release",
      "create",
      tag,
      ...uploadPaths,
      "--repo",
      repo,
      "--title",
      releaseTitle,
      "--notes",
      releaseNotes,
    ],
    { stdio: "inherit", env: ghEnv },
  );
} else {
  execFileSync(
    "gh",
    [
      "release",
      "edit",
      tag,
      "--repo",
      repo,
      "--title",
      releaseTitle,
      "--notes",
      releaseNotes,
      "--draft=false",
      "--prerelease=false",
    ],
    { stdio: "inherit", env: ghEnv },
  );
  execFileSync(
    "gh",
    [
      "release",
      "upload",
      tag,
      ...uploadPaths,
      "--clobber",
      "--repo",
      repo,
    ],
    { stdio: "inherit", env: ghEnv },
  );

  // Remove mangled asset names (`_1.0.0_x64-setup.exe`) stripped by GitHub previously
  for (const legacyAsset of [
    `_${version}_x64-setup.exe`,
    `_${version}_x64-setup.exe.sig`,
  ]) {
    try {
      execFileSync(
        "gh",
        ["release", "delete-asset", tag, legacyAsset, "--yes", "--repo", repo],
        { stdio: "ignore", env: ghEnv },
      );
    } catch {
      // Ignore if absent
    }
  }
}
