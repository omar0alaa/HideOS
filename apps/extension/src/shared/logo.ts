// The HideOS mark (apps/desktop/src-tauri/icons/source.svg), built with DOM
// calls rather than innerHTML, and inline so the content script needs no
// web_accessible_resources that a page could probe for.

const NS = "http://www.w3.org/2000/svg";

export type SvgNode = [tag: string, attrs: Record<string, string>, children?: SvgNode[]];

/** Builds an <svg> from a small tree of [tag, attrs, children]. */
export function svg(doc: Document, viewBox: string, size: number, nodes: SvgNode[]): SVGSVGElement {
  const root = doc.createElementNS(NS, "svg");
  root.setAttribute("viewBox", viewBox);
  root.setAttribute("width", String(size));
  root.setAttribute("height", String(size));
  root.setAttribute("aria-hidden", "true");
  root.setAttribute("focusable", "false");
  const add = (parent: Element, list: SvgNode[]) => {
    for (const [tag, attrs, children] of list) {
      const el = doc.createElementNS(NS, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      if (children) add(el, children);
      parent.append(el);
    }
  };
  add(root, nodes);
  return root;
}

const SHIELD =
  "M512 214c66 54 150 88 236 96 14 1 24 13 24 27v153c0 160-104 268-248 318a40 40 0 0 1-24 0C356 758 252 650 252 490V337c0-14 10-26 24-27 86-8 170-42 236-96z";

export function logo(doc: Document, size: number, gradientId = "hideos-g"): SVGSVGElement {
  return svg(doc, "64 64 896 896", size, [
    [
      "defs",
      {},
      [
        [
          "linearGradient",
          { id: gradientId, x1: "0", y1: "0", x2: "1", y2: "1" },
          [
            ["stop", { offset: "0", "stop-color": "#8b97ff" }],
            ["stop", { offset: "1", "stop-color": "#5865e0" }],
          ],
        ],
      ],
    ],
    ["rect", { x: "64", y: "64", width: "896", height: "896", rx: "208", fill: `url(#${gradientId})` }],
    ["path", { d: SHIELD, fill: "#fff", "fill-opacity": ".96" }],
    ["circle", { cx: "512", cy: "452", r: "64", fill: "#5865e0" }],
    ["path", { d: "M482 490h60l22 150h-104z", fill: "#5865e0" }],
  ]);
}
