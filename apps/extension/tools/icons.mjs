// pnpm icons: makes static/icons/{16,32,48,128}.png from the desktop app's
// 512px icon (apps/desktop/src-tauri/icons/icon.png), so the extension uses
// the same artwork. Box-filter downscale in premultiplied alpha, which keeps
// the rounded corners clean. The outputs are committed; rerun after the app
// icon changes.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { PNG } from "pngjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const source = join(root, "../desktop/src-tauri/icons/icon.png");
const outDir = join(root, "static/icons");

const src = PNG.sync.read(readFileSync(source));

function resize(img, size) {
  const out = new PNG({ width: size, height: size });
  const sx = img.width / size;
  const sy = img.height / size;
  for (let y = 0; y < size; y++) {
    const y0 = y * sy;
    const y1 = y0 + sy;
    for (let x = 0; x < size; x++) {
      const x0 = x * sx;
      const x1 = x0 + sx;
      let r = 0, g = 0, b = 0, a = 0, area = 0;
      for (let py = Math.floor(y0); py < Math.ceil(y1); py++) {
        const wy = Math.min(y1, py + 1) - Math.max(y0, py);
        for (let px = Math.floor(x0); px < Math.ceil(x1); px++) {
          const wx = Math.min(x1, px + 1) - Math.max(x0, px);
          const w = wx * wy;
          const i = (py * img.width + px) * 4;
          const alpha = img.data[i + 3] / 255;
          r += img.data[i] * alpha * w;
          g += img.data[i + 1] * alpha * w;
          b += img.data[i + 2] * alpha * w;
          a += alpha * w;
          area += w;
        }
      }
      const o = (y * size + x) * 4;
      const alpha = a / area;
      out.data[o] = a ? Math.round(r / a) : 0;
      out.data[o + 1] = a ? Math.round(g / a) : 0;
      out.data[o + 2] = a ? Math.round(b / a) : 0;
      out.data[o + 3] = Math.round(alpha * 255);
    }
  }
  return out;
}

mkdirSync(outDir, { recursive: true });
for (const size of [16, 32, 48, 128]) {
  const png = resize(src, size);
  writeFileSync(join(outDir, `${size}.png`), PNG.sync.write(png, { colorType: 6 }));
  console.log(`static/icons/${size}.png`);
}
