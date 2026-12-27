import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const esmDir = resolve("dist/esm");
const cjsDir = resolve("dist/cjs");

mkdirSync(esmDir, { recursive: true });
mkdirSync(cjsDir, { recursive: true });

writeFileSync(
  resolve(esmDir, "package.json"),
  JSON.stringify({ type: "module" }, null, 2) + "\n",
  "utf8"
);

writeFileSync(
  resolve(cjsDir, "package.json"),
  JSON.stringify({ type: "commonjs" }, null, 2) + "\n",
  "utf8"
);
