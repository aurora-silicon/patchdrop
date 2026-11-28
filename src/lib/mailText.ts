// Plain-text helpers for list-correct replies. The Rust core runs the
// authoritative check before anything is sent; this copy gives instant
// feedback while typing and powers the browser mock.

import type { MailDraft, NetiquetteFinding } from "./mailTypes";

const SIG = /^-- ?$/;

/** "On <date>, <name> wrote:" plus the parent quoted with "> ", signature dropped. */
export function quoteForReply(name: string, date: number, body: string): string {
  const lines = body.replace(/\r\n/g, "\n").split("\n");
  const sig = lines.findIndex((l) => SIG.test(l));
  const kept = (sig >= 0 ? lines.slice(0, sig) : lines).join("\n").replace(/\s+$/, "");
  const when = new Date(date * 1000).toUTCString().replace(/:\d\d GMT$/, " UTC");
  const quoted = kept
    .split("\n")
    .map((l) => (l.startsWith(">") ? `>${l}` : l ? `> ${l}` : ">"))
    .join("\n");
  return `On ${when}, ${name} wrote:\n${quoted}\n\n`;
}

const isQuote = (l: string) => l.startsWith(">");
const isAttribution = (l: string) => /wrote:\s*$/.test(l);

/** Netiquette findings in plain English (block = can't send, warn = should fix, tip). */
export function checkReply(d: Pick<MailDraft, "body" | "to" | "cc"> & { listsInThread?: string[] }, width = 75): NetiquetteFinding[] {
  const out: NetiquetteFinding[] = [];
  const lines = d.body.replace(/\r\n/g, "\n").split("\n");
  const own = lines.filter((l) => !isQuote(l) && !isAttribution(l) && l.trim());
  if (!own.length) out.push({ severity: "block", title: "Nothing written yet", detail: "Write your reply under the part you're answering." });

  const firstQuote = lines.findIndex(isQuote);
  const lastOwn = lines.reduce((acc, l, i) => (!isQuote(l) && !isAttribution(l) && l.trim() ? i : acc), -1);
  const firstOwn = lines.findIndex((l) => !isQuote(l) && !isAttribution(l) && l.trim());
  if (firstQuote >= 0 && firstOwn >= 0 && firstOwn < firstQuote && lastOwn < firstQuote)
    out.push({
      severity: "block",
      title: "Reply is above the quote (top-posting)",
      detail: "Kernel lists expect your answer below the lines you reply to. Move your text under the quote, or interleave it point by point.",
    });

  if (/<(html|body|div|p|br|span)\b/i.test(d.body))
    out.push({ severity: "block", title: "Looks like HTML", detail: "Lists drop HTML mail. Write plain text; PatchDrop always sends text/plain." });

  const long = lines.filter((l) => !isQuote(l) && l.length > width && !/^\s*(https?:\/\/\S+|[\w-]+-by: )/.test(l) && !/^[+\- @]/.test(l));
  if (long.length)
    out.push({ severity: "warn", title: `${long.length} line${long.length > 1 ? "s are" : " is"} longer than ${width} characters`, detail: "PatchDrop wraps your text when sending. Code and links are left as they are." });

  const quoted = lines.filter(isQuote).length;
  if (quoted > 40 && own.length < 5)
    out.push({ severity: "warn", title: "Most of the quote isn't needed", detail: "Trim the quote down to the lines you're answering; reviewers read many threads." });

  const tail = lines.slice(Math.max(0, lastOwn - 1), lastOwn + 1).join("\n");
  if (/sent from my (iphone|ipad|android|phone)/i.test(tail))
    out.push({ severity: "warn", title: "Phone footer", detail: "Remove 'Sent from my …' lines before posting to a list." });

  const sig = lines.findIndex((l) => SIG.test(l));
  if (sig >= 0 && lines.length - sig - 1 > 4) out.push({ severity: "tip", title: "Long signature", detail: "Keep signatures to four lines or fewer." });

  const recips = [...d.to, ...d.cc].map((x) => x.toLowerCase());
  for (const list of d.listsInThread ?? [])
    if (!recips.some((r) => r.includes(list.toLowerCase())))
      out.push({ severity: "warn", title: `The list ${list} isn't Cc'd`, detail: "Replies stay on the list so everyone (and lore.kernel.org) sees them. Add it back unless you mean to reply privately." });

  return out;
}
