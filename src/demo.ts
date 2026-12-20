import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { runCli } from "./cli.js";

// Runs the scanner against the committed risky fixture and prints the
// report plus the exit code CI would see. The demo itself exits 0.
const here = dirname(fileURLToPath(import.meta.url));
const fixtureDir = join(here, "..", "..", "fixtures", "demo-project");
const code = await runCli([fixtureDir], {
  stdout: (t) => process.stdout.write(t),
  stderr: (t) => process.stderr.write(t),
});
process.stdout.write(`\nCLI exit code for this fixture: ${code} (1 = high-severity findings present)\n`);
