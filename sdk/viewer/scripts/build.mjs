import { readFileSync, mkdirSync, rmSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const distDir = resolve(rootDir, "dist");
const xtermCssPath = resolve(rootDir, "node_modules/@xterm/xterm/css/xterm.css");

rmSync(distDir, { recursive: true, force: true });
mkdirSync(distDir, { recursive: true });

const xtermCssText = readFileSync(xtermCssPath, "utf8");

const xtermCssPlugin = {
  name: "virtual-xterm-css",
  setup(buildApi) {
    buildApi.onResolve({ filter: /^virtual:xterm-css$/ }, () => ({
      path: "virtual:xterm-css",
      namespace: "virtual-xterm-css",
    }));
    buildApi.onLoad({ filter: /.*/, namespace: "virtual-xterm-css" }, () => ({
      contents: `export default ${JSON.stringify(xtermCssText)};`,
      loader: "js",
    }));
  },
};

// Primary SSR-safe ESM package entrypoint with locally bundled vendor chunks
// (zero external CDN requests; @novnc/novnc and @xterm/xterm load lazily in browser only).
await build({
  entryPoints: [resolve(rootDir, "src/index.ts")],
  outdir: distDir,
  bundle: true,
  splitting: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  chunkNames: "chunks/[name]-[hash]",
  plugins: [xtermCssPlugin],
  sourcemap: false,
  minify: false,
});

console.log("Built @shell-echo/sandbox-viewer ESM bundle into dist/");
