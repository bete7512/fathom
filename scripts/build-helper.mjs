// Build the read-only root helper before bundling. Only Linux ships it (root
// scans go through pkexec), so on macOS and Windows this does nothing.
import { spawnSync } from "node:child_process";

if (process.platform !== "linux") {
  console.log(`fathom-helper: not needed on ${process.platform}, skipping`);
  process.exit(0);
}
const r = spawnSync("cargo", ["build", "--release", "-p", "fathom-helper"], { stdio: "inherit" });
process.exit(r.status ?? 1);
