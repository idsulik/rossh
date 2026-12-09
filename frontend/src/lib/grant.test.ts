import { describe, expect, it } from "vitest";
import { commentIssue, expiryIssue, expiryOf, fromIssue, githubLoginIssue, tomorrow } from "./grant";

describe("grant input checks", () => {
  it("validates from= lists like the backend", () => {
    for (const bad of ['10.0.0.1"', "10.0.0.1 10.0.0.2", "10.0.0.1\n10.0.0.2", "a,,b", "", "x'y", "a\\b", "a;b"]) {
      expect(fromIssue(bad), bad).not.toBe("");
    }
    for (const good of ["10.0.0.0/8", "10.0.0.0/8,*.example.com", "!10.1.2.3,host-?.example.com", "2001:db8::/32"]) {
      expect(fromIssue(good), good).toBe("");
    }
  });

  it("needs an expiry after today", () => {
    const now = new Date(2026, 11, 9, 15, 0);
    expect(tomorrow(now)).toBe("2026-12-10");
    expect(expiryIssue("2026-12-09", now)).not.toBe("");
    expect(expiryIssue("", now)).not.toBe("");
    expect(expiryIssue("2026-12-10", now)).toBe("");
  });

  it("checks GitHub logins and comments", () => {
    expect(githubLoginIssue("octo-cat")).toBe("");
    expect(githubLoginIssue("-octo")).not.toBe("");
    expect(githubLoginIssue("a".repeat(40))).not.toBe("");
    expect(commentIssue("bob@laptop")).toBe("");
    expect(commentIssue("two\nlines")).not.toBe("");
  });
});

describe("expiryOf", () => {
  const now = new Date(2026, 11, 9, 12, 0);
  it("reads expiry-time", () => {
    expect(expiryOf('from="10.0.0.1",expiry-time="20270131"', now)).toEqual({ date: "2027-01-31", expired: false });
    expect(expiryOf('expiry-time="20261201"', now)).toEqual({ date: "2026-12-01", expired: true });
    expect(expiryOf('expiry-time="202612091130"', now)?.expired).toBe(true);
    expect(expiryOf("no-pty", now)).toBeNull();
    expect(expiryOf("", now)).toBeNull();
  });
});
