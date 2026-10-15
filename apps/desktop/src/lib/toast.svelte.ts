export interface Toast {
  id: number;
  text: string;
  tone: "info" | "error";
}

export const toasts = $state<Toast[]>([]);
let nextId = 0;

export function toast(text: string, tone: Toast["tone"] = "info") {
  const id = nextId++;
  toasts.push({ id, text, tone });
  setTimeout(() => {
    const i = toasts.findIndex((t) => t.id === id);
    if (i >= 0) toasts.splice(i, 1);
  }, tone === "error" ? 5000 : 3200);
}
