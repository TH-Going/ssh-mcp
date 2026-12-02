import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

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

function findBundleDir(explicitTarget) {
  const candidates = [];
  if (explicitTarget) {
    candidates.push(path.join(rootDir, "target", explicitTarget, "release", "bundle"));
  }
  candidates.push(path.join(rootDir, "target", "release", "bundle"));

  for (const dir of candidates) {
    if (fs.existsSync(dir)) {
      return dir;
    }
  }
  throw new Error(`未找到 Tauri bundle 输出目录，已检查: ${candidates.join(", ")}`);
}

export function stageReleaseArtifacts({ target = null, outDir = null } = {}) {
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(rootDir, "src-tauri", "tauri.conf.json"), "utf8"),
  );
  const version = tauriConf.version;
  const effectiveTarget =
    target ||
    (process.env.TAURI_ENV_TARGET_TRIPLE || "").trim() ||
    (process.platform === "win32"
      ? "x86_64-pc-windows-msvc"
      : process.platform === "darwin"
        ? process.arch === "arm64"
          ? "aarch64-apple-darwin"
          : "x86_64-apple-darwin"
        : "");

  if (!effectiveTarget) {
    throw new Error(`无法确定构建目标平台 (platform=${process.platform}, arch=${process.arch})`);
  }

  const bundleDir = findBundleDir(target);
  const isWin = effectiveTarget.includes("windows");
  const isMac = effectiveTarget.includes("apple-darwin");

  if (!isWin && !isMac) {
    throw new Error(`暂不支持的发布目标: ${effectiveTarget}`);
  }

  const stageKey = isWin
    ? "windows-x86_64"
    : effectiveTarget.startsWith("aarch64")
      ? "darwin-aarch64"
      : "darwin-x86_64";

  const stageDir = outDir
    ? path.resolve(outDir)
    : path.join(rootDir, "target", "release-stage", stageKey);
  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.mkdirSync(stageDir, { recursive: true });

  const assets = [];
  const updaterPlatforms = {};
  let installerAsset = null;
  let updaterAsset = null;

  if (isWin) {
    const nsisDir = path.join(bundleDir, "nsis");
    if (!fs.existsSync(nsisDir)) {
      throw new Error(`NSIS bundle directory not found: ${nsisDir}`);
    }
    const entries = fs.readdirSync(nsisDir);
    const exeName = entries.find((f) => f.endsWith("-setup.exe"));
    if (!exeName) {
      throw new Error(`No *-setup.exe found in ${nsisDir}`);
    }
    const sigName = `${exeName}.sig`;
    const exePath = path.join(nsisDir, exeName);
    const sigPath = path.join(nsisDir, sigName);
    if (!fs.existsSync(sigPath)) {
      throw new Error(
        `Missing updater signature file: ${sigPath} (ensure TAURI_SIGNING_PRIVATE_KEY is configured)`,
      );
    }

    const cleanExeName = `ssh-mcp_${version}_x64-setup.exe`;
    const cleanSigName = `${cleanExeName}.sig`;
    fs.copyFileSync(exePath, path.join(stageDir, cleanExeName));
    fs.copyFileSync(sigPath, path.join(stageDir, cleanSigName));

    const signature = fs.readFileSync(sigPath, "utf8").trim();
    if (!signature) {
      throw new Error("Windows updater signature file is empty");
    }

    assets.push(cleanExeName, cleanSigName);
    installerAsset = cleanExeName;
    updaterAsset = cleanExeName;
    updaterPlatforms["windows-x86_64-nsis"] = { file: cleanExeName, signature };
    updaterPlatforms["windows-x86_64"] = { file: cleanExeName, signature };
  } else if (isMac) {
    const archLabel = effectiveTarget.startsWith("aarch64") ? "aarch64" : "x64";
    const platformKey = effectiveTarget.startsWith("aarch64")
      ? "darwin-aarch64"
      : "darwin-x86_64";

    const macosDir = path.join(bundleDir, "macos");
    if (!fs.existsSync(macosDir)) {
      throw new Error(`macOS app bundle directory not found: ${macosDir}`);
    }

    const cleanDmgName = `ssh-mcp_${version}_${archLabel}.dmg`;
    const cleanDmgPath = path.join(stageDir, cleanDmgName);
    const dmgDir = path.join(bundleDir, "dmg");
    const existingDmg = fs.existsSync(dmgDir)
      ? fs.readdirSync(dmgDir).find((f) => f.endsWith(".dmg"))
      : null;

    if (existingDmg) {
      fs.copyFileSync(path.join(dmgDir, existingDmg), cleanDmgPath);
    } else {
      // Build a clean drag-to-Applications DMG directly via hdiutil (immune to Finder AppleScript CI timeouts)
      const appEntry = fs.readdirSync(macosDir).find((f) => f.endsWith(".app"));
      if (!appEntry) {
        throw new Error(`No *.app bundle found in ${macosDir}`);
      }
      const dmgWorkDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-mcp-dmg-"));
      try {
        execFileSync("ditto", [
          path.join(macosDir, appEntry),
          path.join(dmgWorkDir, appEntry),
        ]);
        fs.symlinkSync("/Applications", path.join(dmgWorkDir, "Applications"));
        const volName = tauriConf.productName || "服务器控制台";
        execFileSync(
          "hdiutil",
          [
            "create",
            "-volname",
            volName,
            "-srcfolder",
            dmgWorkDir,
            "-ov",
            "-format",
            "UDZO",
            cleanDmgPath,
          ],
          { stdio: "inherit" },
        );
      } finally {
        fs.rmSync(dmgWorkDir, { recursive: true, force: true });
      }
    }

    assets.push(cleanDmgName);
    installerAsset = cleanDmgName;

    const tarEntry = fs.readdirSync(macosDir).find((f) => f.endsWith(".app.tar.gz"));
    if (!tarEntry) {
      throw new Error(
        `No *.app.tar.gz updater archive found in ${macosDir} (ensure createUpdaterArtifacts is true and --bundles includes app)`,
      );
    }
    const sigEntry = `${tarEntry}.sig`;
    const tarPath = path.join(macosDir, tarEntry);
    const sigPath = path.join(macosDir, sigEntry);
    if (!fs.existsSync(sigPath)) {
      throw new Error(
        `Missing macOS updater signature file: ${sigPath} (ensure TAURI_SIGNING_PRIVATE_KEY is configured)`,
      );
    }

    const cleanTarName = `ssh-mcp_${version}_${archLabel}.app.tar.gz`;
    const cleanSigName = `${cleanTarName}.sig`;
    fs.copyFileSync(tarPath, path.join(stageDir, cleanTarName));
    fs.copyFileSync(sigPath, path.join(stageDir, cleanSigName));

    const signature = fs.readFileSync(sigPath, "utf8").trim();
    if (!signature) {
      throw new Error("macOS updater signature file is empty");
    }

    assets.push(cleanTarName, cleanSigName);
    updaterAsset = cleanTarName;
    updaterPlatforms[platformKey] = { file: cleanTarName, signature };
  }

  const manifest = {
    version,
    target: effectiveTarget,
    stageKey,
    installerAsset,
    updaterAsset,
    assets,
    updaterPlatforms,
  };

  fs.writeFileSync(
    path.join(stageDir, "platform-manifest.json"),
    JSON.stringify(manifest, null, 2) + "\n",
    "utf8",
  );

  console.log(`[stage-release] Staged ${stageKey} assets in ${stageDir}: ${assets.join(", ")}`);
  return { stageDir, manifest };
}

const isCliEntry =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCliEntry) {
  const argv = process.argv.slice(2);
  const target = parseFlag(argv, "--target");
  const outDir = parseFlag(argv, "--out-dir");
  stageReleaseArtifacts({ target, outDir });
}
