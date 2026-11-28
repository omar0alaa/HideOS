// Keeps the list of login forms (and of code fields, payment and address
// forms) current on pages that render fields late (SPAs, modals, two-step
// logins). A MutationObserver schedules a rescan, throttled so that a page
// that mutates constantly costs at most one scan per `intervalMs`. Mutations
// inside our own UI hosts are ignored.

import { findLoginForms, type LoginForm } from "./detect";
import { findPageForms, type PageForms } from "./forms";

export interface ScannerOptions {
  intervalMs?: number;
  /** Elements whose own mutations shouldn't trigger a rescan (our UI hosts). */
  isOwnNode?: (node: Node) => boolean;
  onChange: (forms: LoginForm[], page: PageForms) => void;
}

const NONE: PageForms = { otp: [], cards: [], identities: [] };

export class Scanner {
  forms: LoginForm[] = [];
  /** Code fields, payment and address forms from the last scan. */
  page: PageForms = NONE;
  private observer: MutationObserver | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private lastScan = 0;
  private readonly interval: number;

  constructor(
    private readonly doc: Document,
    private readonly opts: ScannerOptions,
  ) {
    this.interval = opts.intervalMs ?? 400;
  }

  start(): void {
    this.scanNow();
    const win = this.doc.defaultView!;
    this.observer = new win.MutationObserver((records) => {
      const own = this.opts.isOwnNode;
      if (own && records.every((r) => own(r.target) || [...r.addedNodes, ...r.removedNodes].every((n) => own(n)))) return;
      this.schedule();
    });
    this.observer.observe(this.doc.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["type", "style", "class", "hidden", "disabled", "aria-hidden", "autocomplete"],
    });
  }

  stop(): void {
    this.observer?.disconnect();
    this.observer = null;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  /** Throttled rescan: leading edge if idle, otherwise trailing. */
  schedule(): void {
    if (this.timer) return;
    const wait = Math.max(0, this.lastScan + this.interval - Date.now());
    this.timer = setTimeout(() => {
      this.timer = null;
      this.scanNow();
    }, wait);
  }

  scanNow(): LoginForm[] {
    this.lastScan = Date.now();
    const forms = findLoginForms(this.doc);
    const page = findPageForms(this.doc, forms);
    const changed = !sameForms(forms, this.forms) || !samePage(page, this.page);
    this.forms = forms;
    this.page = page;
    if (changed) this.opts.onChange(forms, page);
    return forms;
  }
}

function sameForms(a: LoginForm[], b: LoginForm[]): boolean {
  if (a.length !== b.length) return false;
  return a.every((f, i) => {
    const g = b[i]!;
    return (
      f.container === g.container &&
      f.step === g.step &&
      f.username === g.username &&
      f.password === g.password &&
      f.confirm === g.confirm &&
      f.currentPassword === g.currentPassword &&
      f.hiddenUsername === g.hiddenUsername &&
      f.submit === g.submit
    );
  });
}

function sameList<T>(a: T[], b: T[], same: (x: T, y: T) => boolean): boolean {
  return a.length === b.length && a.every((x, i) => same(x, b[i]!));
}

function samePage(a: PageForms, b: PageForms): boolean {
  const parts = <P>(x: { el: Element; part: P }[], y: { el: Element; part: P }[]) => sameList(x, y, (p, q) => p.el === q.el && p.part === q.part);
  return (
    sameList(a.otp, b.otp, (x, y) => x.field === y.field && sameList(x.boxes, y.boxes, (p, q) => p === q)) &&
    sameList(a.cards, b.cards, (x, y) => x.container === y.container && parts(x.fields, y.fields)) &&
    sameList(a.identities, b.identities, (x, y) => x.container === y.container && parts(x.fields, y.fields))
  );
}
