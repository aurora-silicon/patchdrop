// The Developer Certificate of Origin, from the same files the Rust core uses
// (crates/patchdrop-core/src/dco/), so the app shows exactly what is certified.
import text from "../../crates/patchdrop-core/src/dco/dco-1.1.txt?raw";
import summary from "../../crates/patchdrop-core/src/dco/summary.txt?raw";

export const DCO_VERSION = "1.1";
export const DCO_TEXT: string = text;
export const DCO_SUMMARY: string[] = summary.split("\n").filter((l) => l.trim());
