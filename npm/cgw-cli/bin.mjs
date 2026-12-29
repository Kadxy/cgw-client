#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";

const TARGETS = {
  "darwin-arm64": ["cgw-cli-darwin-arm64", "bin/cgw-cli"],
  "darwin-x64": ["cgw-cli-darwin-x64", "bin/cgw-cli"],
  "linux-arm64": ["cgw-cli-linux-arm64", "bin/cgw-cli"],
  "linux-x64": ["cgw-cli-linux-x64", "bin/cgw-cli"],
  "win32-x64": ["cgw-cli-win32-x64", "bin/cgw-cli.exe"],
};

const key = `${process.platform}-${process.arch}`;
const target = TARGETS[key];
if (!target) {
  console.error(
    `cgw-cli: unsupported platform "${key}". Supported targets: ${Object.keys(TARGETS).join(", ")}.`,
  );
  process.exit(1);
}

const [pkg, relBin] = target;
const require = createRequire(import.meta.url);
let binPath;
try {
  binPath = require.resolve(`${pkg}/${relBin}`);
} catch {
  console.error(
    `cgw-cli: missing platform package "${pkg}". Reinstall without --omit=optional (e.g. npm install -g cgw-cli).`,
  );
  process.exit(1);
}

const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (res.error) {
  console.error(`cgw-cli: failed to launch ${binPath}: ${res.error.message}`);
  process.exit(1);
}
if (res.signal) {
  process.kill(process.pid, res.signal);
}
process.exit(res.status ?? 1);
