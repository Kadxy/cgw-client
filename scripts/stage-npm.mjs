#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..");
const WRAPPER_SRC = path.join(REPO_ROOT, "npm", "cgw-cli");
const LICENSE_SRC = path.join(REPO_ROOT, "LICENSE");

const ALL_TARGETS = [
  { pkg: "cgw-cli-darwin-arm64", os: "darwin", cpu: "arm64", goos: "darwin", goarch: "arm64", bin: "cgw-cli" },
  { pkg: "cgw-cli-darwin-x64", os: "darwin", cpu: "x64", goos: "darwin", goarch: "amd64", bin: "cgw-cli" },
  { pkg: "cgw-cli-linux-arm64", os: "linux", cpu: "arm64", goos: "linux", goarch: "arm64", bin: "cgw-cli" },
  { pkg: "cgw-cli-linux-x64", os: "linux", cpu: "x64", goos: "linux", goarch: "amd64", bin: "cgw-cli" },
  { pkg: "cgw-cli-win32-x64", os: "win32", cpu: "x64", goos: "windows", goarch: "amd64", bin: "cgw-cli.exe" },
];

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function usage() {
  console.log(
    `Usage: node scripts/stage-npm.mjs --version <semver> [--out <dir>] [--current-only]

Options:
  --version <semver>  Package version to embed and stage (leading "v" is stripped)
  --out <dir>         Output directory (default: dist/npm)
  --current-only      Only cross-compile the current host platform package
  -h, --help          Show this help message`,
  );
}

function parseOptions() {
  const { values } = parseArgs({
    options: {
      version: { type: "string" },
      out: { type: "string", default: "dist/npm" },
      "current-only": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
    strict: true,
    allowPositionals: false,
  });

  if (values.help) {
    usage();
    process.exit(0);
  }

  const rawVersion = (values.version ?? "").trim().replace(/^v/, "");
  if (!rawVersion) {
    console.error("error: --version <semver> is required");
    usage();
    process.exit(1);
  }
  if (!SEMVER_RE.test(rawVersion)) {
    console.error(`error: invalid semver "${rawVersion}"`);
    process.exit(1);
  }

  const outDir = path.resolve(process.cwd(), values.out);
  const defaultControlUrl = (process.env.CGW_DEFAULT_CONTROL_URL ?? "").trim();
  if (defaultControlUrl && /[\s"']/.test(defaultControlUrl)) {
    console.error("error: CGW_DEFAULT_CONTROL_URL must not contain whitespace or quotes");
    process.exit(1);
  }
  return {
    version: rawVersion,
    outDir,
    currentOnly: Boolean(values["current-only"]),
    defaultControlUrl,
  };
}

function selectTargets(currentOnly) {
  if (!currentOnly) {
    return ALL_TARGETS;
  }
  const match = ALL_TARGETS.find(
    (t) => t.os === process.platform && t.cpu === process.arch,
  );
  if (!match) {
    throw new Error(
      `unsupported host platform "${process.platform}-${process.arch}" for --current-only`,
    );
  }
  return [match];
}

function copyLicense(destDir) {
  if (!existsSync(LICENSE_SRC)) {
    throw new Error(`missing root LICENSE file at ${LICENSE_SRC}`);
  }
  copyFileSync(LICENSE_SRC, path.join(destDir, "LICENSE"));
}

function buildTarget(target, version, outDir, repository, defaultControlUrl) {
  const pkgDir = path.join(outDir, target.pkg);
  const binDir = path.join(pkgDir, "bin");
  const outBin = path.join(binDir, target.bin);

  rmSync(pkgDir, { recursive: true, force: true });
  mkdirSync(binDir, { recursive: true });

  const ldflagsParts = ["-s", "-w", `-X main.version=${version}`];
  if (defaultControlUrl) {
    ldflagsParts.push(
      `-X github.com/Kadxy/cgw-client/internal/enroll.DefaultControlURL=${defaultControlUrl}`,
    );
  }
  const ldflags = ldflagsParts.join(" ");
  execFileSync(
    "go",
    ["build", "-trimpath", `-ldflags=${ldflags}`, "-o", outBin, "./cmd/cgw-cli"],
    {
      cwd: REPO_ROOT,
      stdio: "inherit",
      env: {
        ...process.env,
        CGO_ENABLED: "0",
        GOOS: target.goos,
        GOARCH: target.goarch,
      },
    },
  );

  if (target.os !== "win32") {
    chmodSync(outBin, 0o755);
  }

  const pkgJson = {
    name: target.pkg,
    version,
    description: `CGW CLI binary for ${target.os}/${target.cpu}`,
    license: "MIT",
    os: [target.os],
    cpu: [target.cpu],
    files: ["bin", "LICENSE"],
    repository,
    publishConfig: {
      access: "public",
    },
  };
  writeFileSync(
    path.join(pkgDir, "package.json"),
    `${JSON.stringify(pkgJson, null, 2)}\n`,
    "utf8",
  );
  copyLicense(pkgDir);

  const sizeMiB = (statSync(outBin).size / (1024 * 1024)).toFixed(2);
  console.log(`staged ${target.pkg}@${version} (${sizeMiB} MiB)`);
}

function stageWrapper(version, outDir) {
  const templatePath = path.join(WRAPPER_SRC, "package.json");
  const template = JSON.parse(readFileSync(templatePath, "utf8"));

  const optionalDependencies = {};
  for (const target of ALL_TARGETS) {
    optionalDependencies[target.pkg] = version;
  }

  const wrapperPkg = {
    ...template,
    version,
    optionalDependencies,
  };

  const wrapperOut = path.join(outDir, "cgw-cli");
  rmSync(wrapperOut, { recursive: true, force: true });
  mkdirSync(wrapperOut, { recursive: true });

  writeFileSync(
    path.join(wrapperOut, "package.json"),
    `${JSON.stringify(wrapperPkg, null, 2)}\n`,
    "utf8",
  );

  const binDst = path.join(wrapperOut, "bin.mjs");
  copyFileSync(path.join(WRAPPER_SRC, "bin.mjs"), binDst);
  chmodSync(binDst, 0o755);

  const readmeSrc = path.join(REPO_ROOT, "README.md");
  if (existsSync(readmeSrc)) {
    copyFileSync(readmeSrc, path.join(wrapperOut, "README.md"));
  }
  copyLicense(wrapperOut);

  console.log(`staged cgw-cli@${version} -> ${wrapperOut}`);
  return template.repository;
}

function main() {
  const { version, outDir, currentOnly, defaultControlUrl } = parseOptions();
  const targets = selectTargets(currentOnly);
  mkdirSync(outDir, { recursive: true });

  const repository = stageWrapper(version, outDir);
  for (const target of targets) {
    buildTarget(target, version, outDir, repository, defaultControlUrl);
  }
}

main();
