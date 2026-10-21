// Which frames in a tab have a login form, so that the popup's Fill and the
// keyboard shortcut deliver credentials to exactly one frame, and only to a
// frame that is same-origin with the tab. Frame URLs come from the browser's
// MessageSender, never from the page.

import { sameOrigin } from "../shared/url";

interface FrameInfo {
  url: string;
  hasLogin: boolean;
  focusedAt: number;
}

export class FrameRegistry {
  private readonly tabs = new Map<number, Map<number, FrameInfo>>();

  update(tabId: number, frameId: number, url: string, hasLogin: boolean, focused: boolean, now = Date.now()): void {
    let frames = this.tabs.get(tabId);
    if (!frames) {
      frames = new Map();
      this.tabs.set(tabId, frames);
    }
    if (frameId === 0) {
      // A new top document: frames of the previous page are gone.
      const prev = frames.get(0);
      if (prev && prev.url !== url) {
        for (const id of [...frames.keys()]) if (!sameOrigin(frames.get(id)!.url, url)) frames.delete(id);
      }
    }
    const old = frames.get(frameId);
    frames.set(frameId, { url, hasLogin, focusedAt: focused ? now : old && old.url === url ? old.focusedAt : 0 });
  }

  remove(tabId: number, frameId: number): void {
    this.tabs.get(tabId)?.delete(frameId);
  }

  forgetTab(tabId: number): void {
    this.tabs.delete(tabId);
  }

  /**
   * Frames to try, best first: same-origin frames with a login form, the most
   * recently focused first, then the top frame, then the rest by id.
   */
  candidates(tabId: number, tabUrl: string): number[] {
    const frames = this.tabs.get(tabId);
    if (!frames) return [];
    return [...frames]
      .filter(([, f]) => f.hasLogin && sameOrigin(f.url, tabUrl))
      .sort(([ia, a], [ib, b]) => b.focusedAt - a.focusedAt || (ia === 0 ? -1 : ib === 0 ? 1 : ia - ib))
      .map(([id]) => id);
  }
}
