import { copyFile, mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const assets = [
  "junkit/pow/webassembly/initPowModule.js",
  "junkit/pow/webassembly/initPowModule.wasm",
];

for (const asset of assets) {
  const destination = join(packageRoot, "dist", asset.slice("junkit/".length));
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(join(packageRoot, asset), destination);
}
