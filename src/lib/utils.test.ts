import { describe, expect, it } from "vitest";
import { initials, relTime, wrap75 } from "./utils";

describe("wrap75", () => {
  it("wraps prose at 75 columns and leaves quotes, diffs and trailers alone", () => {
    const long = "word ".repeat(40).trim();
    const out = wrap75(`${long}\n> ${long}\n+${long}\nReviewed-by: Someone With A Long Name <a.very.long.address@example.org>`);
    const lines = out.split("\n");
    for (const l of lines) if (!/^[>+]|^Reviewed-by/.test(l)) expect(l.length).toBeLessThanOrEqual(75);
    expect(out).toContain(`> ${long}`);
    expect(out).toContain(`+${long}`);
  });
});

describe("relTime / initials", () => {
  it("formats", () => {
    expect(relTime(1000, 1030)).toBe("just now");
    expect(relTime(1000, 1000 + 7200)).toBe("2 h ago");
    expect(initials("Christian König <ck@amd.com>")).toBe("CK");
    expect(initials("kernel test robot")).toBe("KR");
  });
});
