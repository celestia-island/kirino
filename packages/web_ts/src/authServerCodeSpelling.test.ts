/**
 * The TS spelling of the auth-server vocabulary must match the Rust serde
 * wire form: ts-rs inherits serde's rename_all, so a drift between the
 * committed binding and the Rust enum would ship a camelCase wire while
 * the server speaks snake_case (R5-a1-a: the ts(rename_all) attribute can
 * flip with all Rust tests green — this file is the TS-side guard).
 *
 * MUT:auth-server-wire-spelling — a camelCase (or any non-snake_case)
 * binding reddens here.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("the auth-server vocabulary spelling", () => {
  it("AuthErrorCode.ts speaks snake_case, matching the Rust serde form", () => {
    const src = readFileSync(new URL("./generated/AuthErrorCode.ts", import.meta.url), "utf8");
    expect(src).toContain('"invalid_credentials"');
    expect(src).toContain('"passkey_already_registered"');
    expect(src).toContain('"second_factor_required"');
    expect(src).not.toContain('"invalidCredentials"');
    expect(src).not.toContain('"secondFactorRequired"');
  });

  it("both auth-server bindings are re-exported from the package entry", () => {
    const entry = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
    expect(entry).toContain('export type { AuthError } from "./generated/AuthError"');
    expect(entry).toContain('export type { AuthErrorCode } from "./generated/AuthErrorCode"');
  });
});
