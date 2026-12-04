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
import { describe, expect, it } from "vitest";
import authErrorCodeSource from "./generated/AuthErrorCode.ts?raw";
import indexSource from "./index.ts?raw";

describe("the auth-server vocabulary spelling", () => {
  it("AuthErrorCode.ts speaks snake_case, matching the Rust serde form", () => {
    expect(authErrorCodeSource).toContain('"invalid_credentials"');
    expect(authErrorCodeSource).toContain('"passkey_already_registered"');
    expect(authErrorCodeSource).toContain('"second_factor_required"');
    expect(authErrorCodeSource).not.toContain('"invalidCredentials"');
    expect(authErrorCodeSource).not.toContain('"secondFactorRequired"');
  });

  it("both auth-server bindings are re-exported from the package entry", () => {
    expect(indexSource).toContain('export type { AuthError } from "./generated/AuthError"');
    expect(indexSource).toContain('export type { AuthErrorCode } from "./generated/AuthErrorCode"');
  });
});
