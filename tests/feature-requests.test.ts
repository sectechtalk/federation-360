// Getting started > Feature requests opens Remediation 360's own Feature requests page with Federation 360 chosen
// (owner, 2026-12-04: the Feature requests page in every 360 app).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { r360FeedbackUrl } from "../src/lib/contain";

describe("Feature requests", () => {
  it("links to #feedback/Federation 360 on the cleaned Remediation 360 address", () => {
    expect(r360FeedbackUrl("http://localhost:3660/")).toBe("http://localhost:3660/#feedback/Federation%20360");
    expect(r360FeedbackUrl("")).toBe("http://localhost:3660/#feedback/Federation%20360");
    expect(r360FeedbackUrl("http://evil.example:3660")).toBe("http://localhost:3660/#feedback/Federation%20360");
    expect(r360FeedbackUrl("https://r.example.com/x?y")).toBe("https://r.example.com/#feedback/Federation%20360");
  });
  it("is a New hire page next to Start here, with its own icon", () => {
    const app = readFileSync(resolve(process.cwd(), "src/App.tsx"), "utf8");
    expect(app).toMatch(/\{ id: "feedback", label: "Feature requests", group: "New hire", icon: "ticket", el: FeatureRequests \}/);
    expect(app.match(/icon: "ticket"/g)).toHaveLength(1);
  });
});
