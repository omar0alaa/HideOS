// Content script entry (all http/https frames, document_idle).

import { ext } from "../shared/api";
import type { TabMessage } from "../shared/messages";
import { startContent, type ContentInstance } from "./main";

declare global {
  // eslint-disable-next-line no-var
  var __hideosContent: ContentInstance | null | undefined;
}

// After an extension update Chrome re-injects us into open tabs (see the
// background's onInstalled); stop the orphaned previous copy first.
try {
  globalThis.__hideosContent?.stop();
} catch {
  // the old copy's context is gone
}

globalThis.__hideosContent = startContent({
  win: window,
  send: (message) => ext.runtime.sendMessage(message),
  listen: (handler) => {
    const listener = (message: unknown, _sender: unknown, sendResponse: (r: unknown) => void) => {
      if (!message || typeof message !== "object" || !("type" in message)) return false;
      Promise.resolve(handler(message as TabMessage)).then(
        (r) => sendResponse(r),
        () => sendResponse(undefined),
      );
      return true;
    };
    ext.runtime.onMessage.addListener(listener);
    return () => ext.runtime.onMessage.removeListener(listener);
  },
});
