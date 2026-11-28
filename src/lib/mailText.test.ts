import { describe, expect, it } from "vitest";
import { checkReply, quoteForReply } from "./mailText";

const lists = ["amd-gfx@lists.freedesktop.org"];
const base = { to: ["rita@amd.example"], cc: ["amd-gfx@lists.freedesktop.org"], listsInThread: lists };

describe("quoteForReply", () => {
  it("quotes every line, drops the signature and adds an attribution", () => {
    const q = quoteForReply("Rita", 0, "Looks good.\n\n> older\n-- \nRita\nAMD");
    expect(q).toMatch(/^On .*, Rita wrote:\n/);
    expect(q).toContain("> Looks good.\n>\n>> older");
    expect(q).not.toContain("AMD");
  });
});

describe("checkReply (netiquette)", () => {
  it("passes a trimmed bottom-posted reply that keeps the list", () => {
    expect(checkReply({ ...base, body: "On Mon, Rita wrote:\n> Does it happen on resume?\n\nYes, the same ordering is needed there. v2 will fix it.\n" })).toEqual([]);
  });
  it("blocks top-posting", () => {
    const f = checkReply({ ...base, body: "Yes, will fix.\n\nOn Mon, Rita wrote:\n> Does it happen on resume?\n" });
    expect(f.map((x) => x.severity)).toContain("block");
    expect(f[0].title).toMatch(/top-posting/);
  });
  it("blocks HTML and empty replies", () => {
    expect(checkReply({ ...base, body: "<div>hi</div>" }).some((x) => /HTML/.test(x.title))).toBe(true);
    expect(checkReply({ ...base, body: "> only a quote\n" }).some((x) => /Nothing written/.test(x.title))).toBe(true);
  });
  it("warns about long lines, phone footers and a dropped list", () => {
    const f = checkReply({ to: ["rita@amd.example"], cc: [], listsInThread: lists, body: "> q\n\n" + "x".repeat(90) + "\n\nSent from my iPhone\n" });
    const titles = f.map((x) => x.title).join("|");
    expect(titles).toMatch(/longer than 75/);
    expect(titles).toMatch(/Phone footer/);
    expect(titles).toMatch(/amd-gfx@lists.freedesktop.org isn't Cc'd/);
  });
  it("leaves trailers, links and diff lines alone", () => {
    const body = "> q\n\nReviewed-by: Someone With A Very Long Name Indeed <someone.with.a.long.address@example.org>\nhttps://lore.kernel.org/all/" + "a".repeat(80) + "\n";
    expect(checkReply({ ...base, body })).toEqual([]);
  });
});
