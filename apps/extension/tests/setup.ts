import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setLayoutAvailable } from "../src/content/visibility";

// jsdom has no layout engine: every box is 0x0. The style-based visibility
// checks still run; the bounding-box ones are switched off.
setLayoutAvailable(false);

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

export function fixture(name: string): string {
  return readFileSync(join(__dirname, "fixtures", name), "utf8");
}

export function loadFixture(name: string): void {
  document.body.innerHTML = fixture(name);
}
