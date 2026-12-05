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
import loginResponseSource from "./generated/LoginResponse.ts?raw";
import indexSource from "./index.ts?raw";
import authErrorSource from "./generated/AuthError.ts?raw";

// The 23 members include A2's session-lifecycle codes, A5's OAuth pair, A6's
// CSRF member and A7's invitation trio — the set-equality assertion (MUT:auth-server-wire-spelling)
// catches any member that goes missing; A2's session-lifecycle codes, A5's OAuth pair and
// A6's CSRF member — the set-equality assertion (R1-a6-a MUT:auth-server-wire-spelling)
// catches any member that goes missing
// (session_expired,
// session_revoked, session_invalid, session_store_unavailable) — added by
// kirino #263 and pinned here so a TS-side spelling drift reddens the same
// way a serde-side flip does: MUT:auth-server-wire-spelling catches it,
// and the set-equality assertion never accepts a count-preserving alias.
describe("the auth-server vocabulary spelling", () => {
  it("AuthErrorCode.ts speaks snake_case, matching the Rust serde form", () => {
    expect(authErrorCodeSource).toContain('"invalid_credentials"');
    expect(authErrorCodeSource).toContain('"passkey_already_registered"');
    expect(authErrorCodeSource).toContain('"second_factor_required"');
    expect(authErrorCodeSource).not.toContain('"invalidCredentials"');
    expect(authErrorCodeSource).not.toContain('"secondFactorRequired"');
  });

  it("AuthError.ts keeps the snake_case field names", () => {
    // The STRUCT binding's fields (R9-a1-r9-b M8b: a codePath/httpStatus
    // rename survived every Rust test and the entry guard).
    expect(authErrorSource).toContain("code_path");
    expect(authErrorSource).toContain("http_status");
    expect(authErrorSource).not.toContain("codePath");
    expect(authErrorSource).not.toContain("httpStatus");
  });

  it("the AuthErrorCode union is complete, not a subset", () => {
    // R9-a1-r9-b M8a: a shrinking union passes a contains-guard — count
    // the members instead.
    const line = authErrorCodeSource.split("\n").find((l) => l.startsWith("export type AuthErrorCode"));
    // SET EQUALITY, not a count (R9-a1-r9-b: a count-preserving duplicate
    // alias lost a wire code while staying at 11 members).
    const members = new Set((line?.split(" = ")[1] ?? "").split(" | ").map((v) => v.split('"').join("").replace(";", "").trim()));
    const expected = new Set([
      "invalid_credentials", "unknown_account", "second_factor_required",
      "second_factor_invalid", "password_login_disabled", "mailbox_not_locked",
      "mailbox_locked", "passkey_not_configured", "passkey_invalid",
      "passkey_already_registered", "too_many_attempts",
      "session_expired", "session_revoked", "session_invalid",
      "session_store_unavailable", "auth_facility_unavailable",
      "password_weak", "oauth_failed", "oauth_provider_denied", "csrf_invalid",
      "invitation_required", "invitation_invalid", "registration_closed",
    ]);
    expect(members).toEqual(expected);
  });

  it("the core's policy-violation vocabulary is re-exported too", () => {
    // A9: a webui that edits a policy needs the names the server refuses
    // with. A type alias ships no runtime value, so this entry re-export
    // CATCHES a binding that went missing (MUT:auth-server-re-exported) — nothing
    // else imports the type
    // yet, so the guard is the only net.
    expect(indexSource).toContain(
      'export type { LoginPolicyViolation } from "./generated/LoginPolicyViolation"',
    );
  });

  it("all three auth-server bindings are re-exported from the package entry", () => {
    expect(indexSource).toContain('export type { AuthError } from "./generated/AuthError"');
    expect(indexSource).toContain('export type { AuthErrorCode } from "./generated/AuthErrorCode"');
    expect(indexSource).toContain('export type { LoginResponse } from "./generated/LoginResponse"');
  });

  it("LoginResponse.ts keeps the outcome tag and the snake_case fields", () => {
    // R1-a3-r1-b M8j: a fully mangled binding passed every suite — the
    // outcome tag and the field names are the wire contract.
    const src = loginResponseSource;
    // EVERY outcome tag and its snake_case shape (R16-a3-leg2 M8e/M8f: a
    // whole variant could be deleted, and `locked`→`Locked`, with the suite
    // green — the binding has no other consumer).
    for (const tag of [
      '"granted"',
      '"needs_factor"',
      '"needs_enrollment"',
      '"password_change_required"',
      '"locked"',
      '"refused"',
    ]) {
      expect(src, `LoginResponse carries the ${tag} outcome`).toContain(tag);
    }
    expect(src).toContain("pending_token");
    // The Refused variant NESTS the shared AuthError (one wire form per
    // refusal concept) — the binding imports it rather than repeating
    // code_path/http_status inline.
    expect(src).toContain('import type { AuthError } from "./AuthError"');
    expect(src).toContain("error: AuthError");
    expect(src).not.toContain("pendingToken");
    expect(src).not.toContain("codePath");
  });
});
