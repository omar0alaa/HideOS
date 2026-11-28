// Passkey content script entry (all http/https frames, isolated world,
// document_start, so it is listening before any page script can ask).

import { ext } from "../shared/api";
import { frameAllowed, type FrameLike } from "./frames";
import { startPasskeys } from "./passkeys";

startPasskeys({
  win: window,
  send: (message) => ext.runtime.sendMessage(message),
  frameAllowed: () => frameAllowed(window as unknown as FrameLike),
});
