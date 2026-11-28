import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function relTime(ts: number, now = Date.now() / 1000): string {
  if (!ts) return "never";
  const d = Math.max(0, now - ts);
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  if (d < 86400 * 30) return `${Math.floor(d / 86400)} d ago`;
  return new Date(ts * 1000).toLocaleDateString();
}

export function initials(name: string): string {
  const parts = name.replace(/<.*>/, "").trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "?") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase();
}

/** Wrap prose at `width` columns like the backend does (quotes/diff/trailers untouched). */
export function wrap75(text: string, width = 75): string {
  return text
    .split("\n")
    .map((line) => {
      if (line.length <= width || /^[>+\-@ \t]/.test(line) || /^[A-Za-z-]+-by: /.test(line)) return line.trimEnd();
      const out: string[] = [];
      let cur = "";
      for (const w of line.split(/\s+/).filter(Boolean)) {
        if (cur && cur.length + 1 + w.length > width) {
          out.push(cur);
          cur = w;
        } else cur = cur ? `${cur} ${w}` : w;
      }
      if (cur) out.push(cur);
      return out.join("\n");
    })
    .join("\n");
}
