// Page-world script (manifest `"world": "MAIN"`, document_start, all frames):
// wraps navigator.credentials.create and .get so HideOS can offer its own
// passkeys. It decides nothing about trust and holds nothing secret: it
// serialises the page's request, hands it to the extension's content script
// and turns the answer into the objects the page expects. Whenever HideOS
// can't or shouldn't answer, the browser's own function gets the original
// arguments, so device passkeys and security keys keep working.

import { installWebAuthn } from "./install";

installWebAuthn(window);
