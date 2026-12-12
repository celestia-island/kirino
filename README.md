<p align="center"><img src="https://raw.githubusercontent.com/celestia-island/celestia-island.github.io/main/res/logos/kirino.webp" alt="kirino" width="240" /></p>

<h1 align="center">Kirino</h1>

<div align="center">
  <strong>Trait-based auth, RBAC, and trust scoring</strong>
</div>

<br />

<div align="center">
  <a href="https://github.com/celestia-island/kirino/actions">
    <img src="https://img.shields.io/github/actions/workflow/status/celestia-island/kirino/checks.yml?branch=master"
      alt="CI Status" />
  </a>
  <a href="https://crates.io/crates/kirino">
    <img src="https://img.shields.io/crates/v/kirino" alt="Crates.io Version" />
  </a>
  [![License: SySL](https://img.shields.io/badge/license-SySL%201.0-blue)](https://sysl.celestia.world)</div>

<div align="center">

**English** · [简体中文](docs/zh-Hans/guides/index.md) · [繁體中文](docs/zh-Hant/guides/index.md) · [日本語](docs/ja/guides/index.md) · [한국어](docs/ko/guides/index.md) · [Français](docs/fr/guides/index.md) · [Español](docs/es/guides/index.md) · [Русский](docs/ru/guides/index.md) · [العربية](docs/ar/guides/index.md)

</div>

A fully generic, trait-based authentication and authorization framework for Rust. Provides identity types, credential management, passport challenges, a complete RBAC system (RBAC0/1/2) implementing the ANSI INCITS 359-2004 standard, and a dynamic authorization layer with trust scoring, anomaly detection, and DO-178C inspired autonomy levels (L0–L4).

> Still in development, the API may change in the future.

## Features

- 🛡️ **Zero-Trust Architecture**: Anonymous, Basic, Temporary, and Service identity types
- 🔑 **Multi-Credential Support**: One-time tokens, JWT, service tokens, and more
- 🎫 **Passport Challenges**: Static password, key pair, OAuth, TOTP/HOTP, captcha, biometric
- 🔒 **Argon2 Password Hashing**: Secure password verification out of the box
- 🔐 **Password Policy**: Bootstrap temporary passwords, forced first-login change and max-age rotation as one kernel rule
- 🎯 **Full RBAC System**: RBAC0 (base), RBAC1 (hierarchy), RBAC2 (constraints)
- 🔄 **Role Inheritance**: Multi-level role hierarchies with cycle detection
- ⛓️ **Separation of Duty**: SSD (static) and DSD (dynamic) constraint enforcement
- 📊 **Cardinality & Prerequisite Constraints**: Limit role holders and enforce role prerequisites
- ⏱️ **Temporal Constraints**: Time-bounded role validity with automatic expiry
- 💾 **In-Memory First**: Zero-dependency reference implementations for all backends
- 🗄️ **Pluggable Storage**: Trait-based backends for SQL, Redis, and more
- 📝 **Audit Logging**: Three-layer composable audit (sink + policy engine + analyzer)
- 🧠 **Dynamic Authorization**: Runtime risk scoring with trust decay, anomaly detection, and domain scoping
- 🎛️ **Autonomy Levels**: DO-178C inspired L0–L4 autonomy levels with configurable strategies
- 🔍 **Anomaly Detection**: Sliding-window z-score pattern deviation with adaptive baselines
- 📉 **Trust Decay**: Configurable exponential trust decay with background worker
- 🧩 **Fully Generic**: Define your own `Permission` and `Subject` types via traits
- ⚡ **Async/Tokio**: Built on async Rust with Tokio runtime
- 🔌 **JWT Integration**: Built-in JWT issuance and verification
- 🏛️ **OAuth/OIDC Provider**: the issuing side — client registry with exact-match redirects, the authorize decision, atomic codes, EdDSA ID tokens, scope-trimmed userinfo, discovery + JWKS — pure logic over host stores
- 🚪 **Logout That Logs Out**: an RP can only end its own users' sessions, the post-logout redirect is registered or refused, and the cascade revokes grants before it clears a cookie — plus a per-RP signed back-channel token with no `nonce`
- 🔑 **Proof of Possession**: DPoP (RFC 9449) and mTLS (RFC 8705) — a token bound to a key or a certificate, so a stolen copy is not a stolen session; every request-side binding claim (`htm`/`htu`/`iat`/`jti`/`ath`/`cnf.jkt`, `x5t#S256`) is checked here; the JWT header (`typ`/`alg`/`jwk`) and the signature stay with the host's verifier, whose obligations are spelled out
- 🤝 **Service-to-Service Auth**: `private_key_jwt` (nothing shared travels, and a leaked token store authenticates nothing) and `client_credentials` (a token with no user behind it — the host can tell, exactly)
- 📺 **Device Flow**: RFC 8628 — a `user_code` from a look-alike-free alphabet, `slow_down` that really grows the interval, and a pairing that is decided exactly once and never survives its own approval
- 🔐 **MFA Orchestration**: factor policies (`all` / `any`), a journey across steps, step-up as `amr`/`acr` judged against a declared scale, and single-use recovery codes through the consumable store — pure logic over the host's verifiers
- 🎟️ **Single-Use Credentials**: One atomic claim contract for authorization codes, device codes, `state` and recovery codes — in-memory or multi-replica (`store-db`)

## Quick start

Add kirino to your `Cargo.toml`:

```toml
[dependencies]
kirino = "0.14"
tokio = { version = "1", features = ["full"] }
serde = { version = "1", features = ["derive"] }
```

Define your permissions and roles:

```rust
use kirino::rbac::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum MyPermission {
    DocumentRead,
    DocumentWrite,
    UserManage,
}

impl PermissionTrait for MyPermission {
    fn name(&self) -> &str {
        match self {
            Self::DocumentRead => "document:read",
            Self::DocumentWrite => "document:write",
            Self::UserManage => "user:manage",
        }
    }

    fn domain(&self) -> &'static str {
        match self {
            Self::DocumentRead | Self::DocumentWrite => "document",
            Self::UserManage => "user",
        }
    }
}

fn setup() {
    let mut role_registry = StaticRoleRegistry::new();
    role_registry.register(SimpleRole::new("admin", [
        MyPermission::DocumentRead, MyPermission::DocumentWrite,
        MyPermission::UserManage,
    ].into()));
    role_registry.register(SimpleRole::new("viewer", [
        MyPermission::DocumentRead,
    ].into()));

    let perm_registry = StaticPermissionRegistry::new([
        MyPermission::DocumentRead, MyPermission::DocumentWrite,
        MyPermission::UserManage,
    ].into());

    // Pass plain values — the engine wraps them internally via Shared<Arc>
    let engine = RbacEngine::new(role_registry, perm_registry, InMemoryAssignmentStore::<String, MyPermission>::new());
}
```

Or use the built-in `AuthService` for a complete setup:

```rust,no_run
use kirino::service::login::{AuthService, build_default_engine};
use kirino::database::memory::InMemoryUserDatabase;

let db = InMemoryUserDatabase::new();
let engine = build_default_engine();
let service = AuthService::new(db, "jwt-secret", 24, engine, "admin", "viewer");
```

## Documentation

Multilingual documentation is available:

| Language | Index |
|----------|-------|
| English | [docs/en/guides/index.md](docs/en/guides/index.md) |
| 简体中文 (Simplified Chinese) | [docs/zh-Hans/guides/index.md](docs/zh-Hans/guides/index.md) |
| 繁體中文 (Traditional Chinese) | [docs/zh-Hant/guides/index.md](docs/zh-Hant/guides/index.md) |
| 日本語 (Japanese) | [docs/ja/guides/index.md](docs/ja/guides/index.md) |
| 한국어 (Korean) | [docs/ko/guides/index.md](docs/ko/guides/index.md) |
| Русский (Russian) | [docs/ru/guides/index.md](docs/ru/guides/index.md) |
| Español (Spanish) | [docs/es/guides/index.md](docs/es/guides/index.md) |
| Français (French) | [docs/fr/guides/index.md](docs/fr/guides/index.md) |
| العربية (Arabic) | [docs/ar/guides/index.md](docs/ar/guides/index.md) |

Crate-level API documentation is available at [docs.rs/kirino](https://docs.rs/kirino).

## Architecture

Kirino is a layered authentication and authorization framework:

```mermaid
graph TD
    subgraph SERVICE["Service Layer"]
        AUTH["AuthService<br/>register / login / verify"]
        SESSION["SessionManager<br/>create / activate / destroy"]
    end

    subgraph AUTHN["Authentication Layer"]
        IDENTITY["Identity<br/>Anonymous / Basic / Temporary / Service"]
        CREDENTIAL["Credential<br/>OneTime / JWT / ServiceToken"]
        PASSPORT["Passport<br/>StaticPassword / KeyPair / OAuth / DynamicPassword / Captcha / Biometric"]
    end

    subgraph AUTHZ["Authorization Layer (RBAC)"]
        ENGINE["RbacEngine<br/>check / check_batch / check_hierarchical"]
        STORE["AssignmentStore / RoleStore"]
        CONSTRAINTS["ConstraintValidator<br/>SSD / DSD / Cardinality / Prerequisite"]
        CACHE["PermissionCache<br/>TTL-based LRU"]
        AUDIT["AuditLogger<br/>Sink + PolicyEngine + Analyzer"]
    end

    subgraph DYN["Dynamic Authorization"]
        ARBITER["AuthorizationArbiter<br/>authorize / risk_score / feedback"]
        TRUST["TrustScore + TrustDecayWorker"]
        ANOMALY["AnomalyDetector<br/>Sliding window + z-score"]
        POLICY["DynamicPolicy<br/>5-dim risk + autonomy L0-L4"]
        DOMAIN["TaskDomain + DomainScope"]
    end

    subgraph DB["Database Layer"]
        MEMORY["InMemory Stores<br/>(zero-dependency ref impl)"]
        DYNAMIC["Dynamic Auth<br/>(feature: rbac-dynamic)"]
        CACHE["Permission Cache<br/>(TTL-based)"]
    end

    IDENTITY --> CREDENTIAL --> PASSPORT --> AUTH --> SESSION
    SESSION --> ENGINE
    ENGINE --> STORE
    ENGINE --> CONSTRAINTS
    ENGINE --> CACHE
    ENGINE --> AUDIT
    ENGINE --> ARBITER
    ARBITER --> TRUST
    ARBITER --> ANOMALY
    ARBITER --> POLICY
    ARBITER --> DOMAIN
    ARBITER --> AUDIT
    STORE --> MEMORY
    STORE --> SQL
    CACHE --> REDIS
```

## Core Concepts

### Authentication Pipeline

Kirino authenticates users through a three-step pipeline:

```mermaid
flowchart LR
    I["Identity<br/>Who are you?"]
    C["Credential<br/>Prove it"]
    P["Passport<br/>Challenge accepted"]

    I --> C --> P
```

### RBAC Layers

Implements all three levels of the ANSI INCITS 359-2004 RBAC standard:

```mermaid
graph TD
    subgraph RBAC0["RBAC0 — Base"]
        B0["Subject ↔ Role ↔ Permission"]
    end
    subgraph RBAC1["RBAC1 — Hierarchy"]
        B1["Role inheritance with cycle detection"]
    end
    subgraph RBAC2["RBAC2 — Constraints"]
        B2["SSD / DSD / Cardinality / Prerequisite / Temporal"]
    end
    RBAC0 --> RBAC1 --> RBAC2
```

### Decision Flow

```mermaid
flowchart TD
    START(["check(subject, permission)"]) --> CACHE{"Cache hit?"}
    CACHE -->|yes| RETURN_CACHED(["Return cached result"])
    CACHE -->|no| DENIED{"In denied_permissions?"}
    DENIED -->|yes| RETURN_DENY(["DENY — persist to cache"])
    DENIED -->|no| EXTRA{"In extra_permissions?"}
    EXTRA -->|yes| RETURN_ALLOW(["ALLOW — persist to cache"])
    EXTRA -->|no| ROLES["Resolve assigned roles"]
    ROLES --> HIER["Expand role hierarchy"]
    HIER --> CHECK["Permission ∈ role permissions?"]
    CHECK -->|yes| RETURN_ALLOW2(["ALLOW — persist to cache"])
    CHECK -->|no| RETURN_DENY2(["DENY — persist to cache"])
```

**Deny-override semantics**: Denied permissions always take precedence over granted ones — even over role-based or extra permissions.

### Password Policy

Credential hygiene is part of access control, so it lives in the same surface as the permission catalog (`rbac::policy`) instead of in per-service configuration. `PasswordPolicy` carries two rules — *the bootstrap password must be changed on first login* and *a password must be changed after N days* — behind one master switch, and `PasswordPolicy::change_requirement(&state, now)` is a pure decision function with the clock injected:

```mermaid
flowchart TD
    STATE["PasswordState<br/>(is_initial, changed_at)"] --> POLICY{"PasswordPolicy<br/>enabled?"}
    POLICY -->|no| OK(["None — continue"])
    POLICY -->|yes| FIRST{"initial password<br/>and switch on?"}
    FIRST -->|yes| REASON1(["InitialPassword"])
    FIRST -->|no| AGE{"age ≥ max_age_days?"}
    AGE -->|yes| REASON2(["Expired"])
    AGE -->|no| OK
```

The expiry rule is inclusive: a password that has reached exactly `max_age_days` is already stale. Callers get a reason enum, not a boolean, so a first-login change (a one-time operator secret) is distinguishable from a routine rotation in API responses and audit records.

First-run bootstrap is one kernel helper — a random temporary password (never a fixed literal, paste-safe in a shell or a URL, always strong enough for `validate_password`) plus the initial-password state and the one-time operator log line:

```rust,no_run
use chrono::Utc;
use kirino::rbac::policy::{PasswordPolicy, bootstrap_credential};

let credential = bootstrap_credential("admin", Utc::now());
// hash credential.password() into the account, persist credential.state() ...
credential.emit_log(); // temporary password, printed once on the bootstrap terminal

let policy = PasswordPolicy::new(true, Some(90));
assert_eq!(
    policy.change_requirement(&credential.state(), Utc::now()).unwrap().as_str(),
    "initial_password",
);
```

A service persists the pair (`is_initial`, `changed_at`) next to the password hash — see `PasswordStateStore` — and writes `PasswordState::rotated(now)` when the user changes it. Accounts that predate the tracking are adopted by the service, not guessed by the kernel.

### Login Pipeline

The policies above — second factors, password expiry, lockout — each had a decision function and no caller: every consuming service hand-wrote its own sequence. `kirino::service::login::pipeline` (feature `login-pipeline`, on by default) is the sequence, written once. A host supplies four ports over its own tables — `CredentialVerifier`, `FactorSource`, `LockoutStore` (a table, so a lockout outlives the process and counts across replicas) and `LoginAuditSink` — plus the `PasswordStateStore` and a `ConsumableStore` for logins parked between the password and the factor step. `LoginPipeline::password_login` runs one sign-in through, in a fixed order the tests pin: lockout check, credential check (an unknown account pays the same Argon2id cost as a wrong password), failure counting with one `InvalidCredentials` for both, password state (a stale password yields `PasswordChangeRequired`, never a token), the MFA gate (`NeedsFactor` under a single-use token), and only then `lockout.clear` and `Granted { amr, acr }`. `complete_login` finishes a parked sign-in — a wrong proof does not consume it, a token is bound to the client hop it was issued to, five wrong proofs void it — and `change_password` writes the hash and the rotated state in one transaction. No event the pipeline audits carries a password, a proof or a token. kirino's own `AuthService` runs through it too (`with_password_policy`, `with_mfa`, `with_lockout_store` …), with defaults that keep its historical behaviour.

**First user**: the deployment model is invitation-only, with one deliberate exemption — the first account on an empty install may become an administrator without an invitation, because an empty install cannot otherwise be operated. It is opt-in (`AuthService::with_auto_admin_first_user(true)`, off by default) and applies to the first account only; every later account goes through the invitation path.

### Login Modes

Every service that shows a login panel answers the same question — *how may a visitor sign in here?* — with one [`AuthMode`](https://docs.rs/kirino/latest/kirino/auth/mode/enum.AuthMode.html) and the method list that goes with it:

| Mode | Meaning | Login page | Local password |
|------|---------|------------|----------------|
| `Local` | Self-contained credentials — the shape of an independently deployed instance | yes | offered |
| `Federated` | Local credentials **plus** third-party providers; external identities are linked to local accounts | yes, with a channel picker | the deployment's choice |
| `Relay` | One designated external login source: **no login page of its own**, the browser is sent to the central site with a return address, and the callback mints a local session | no | structurally refused |

The mode is a *summary*, not a second source of truth: [`LoginPolicy::validate`](https://docs.rs/kirino/latest/kirino/auth/mode/struct.LoginPolicy.html#method.validate) refuses any discovery document whose mode disagrees with its own method list, offers a password in relay mode, or carries a navigation target that is not a same-origin path.

```rust
use kirino::auth::mode::{AuthMode, LoginMethodDescriptor, LoginPolicy, LoginPolicyViolation};

// A federated deployment: password card plus one provider entrance.
let policy = LoginPolicy {
    mode: AuthMode::Federated,
    methods: vec![LoginMethodDescriptor::oauth(
        "example-idp", "/api/auth/oauth/example-idp", "Sign in with Example",
    )],
    ..LoginPolicy::local()
};
policy.validate().expect("consistent");

// The mode is derived, never guessed: a relay source excludes everything else.
assert_eq!(AuthMode::derive(true, 3), AuthMode::Relay);
assert_eq!(AuthMode::derive(false, 1), AuthMode::Federated);
assert_eq!(AuthMode::derive(false, 0), AuthMode::Local);

// A relay document that still offers the password card contradicts itself.
let mut broken = LoginPolicy::relay("/api/auth/relay", "return_to");
broken.password = true;
assert_eq!(broken.validate(), Err(LoginPolicyViolation::PasswordInRelayMode));
```

A sign-in proven elsewhere — the provider callback, the relay source, a passkey assertion — finishes through one entry, `AuthService::complete_login`, which issues exactly the token a password sign-in would and, unlike the password path, consults neither the password switch nor the rate limiter. Which local account an external identity maps to is the host's policy, recorded through the `ExternalIdentityStore` trait: the provider's stable subject is the key (never an email address), one external identity belongs to exactly one account, and nothing is provisioned implicitly.

With the `ts` feature, the wire types are exported as TypeScript bindings (`cargo test -p kirino --lib --features ts export_bindings`) into `packages/web_ts/src/generated/`, so the npm package `@celestia-island/kirino` ships the contract as types instead of a hand-written copy.

#### Relay and providers

Relay mode is a deployment shape, so it is **read from the environment** with family-wide names and no service prefix — `AUTH_RELAY_ISSUER`, `AUTH_RELAY_CLIENT_ID`, `AUTH_RELAY_CLIENT_SECRET` (absent = public client), `AUTH_RELAY_REDIRECT_URL` (its path ends in `/callback`; the entry route is the same path without the suffix), `AUTH_RELAY_RETURN_ORIGINS` (the exact origins a return address may name), plus optional `AUTH_RELAY_AUTHORIZE_URL` / `_TOKEN_URL` / `_USERINFO_URL` (otherwise resolved from the issuer's OIDC discovery document) and `AUTH_RELAY_SCOPES` / `_RETURN_PARAM` / `_BREAK_GLASS`; and `AUTH_MODE`, the optional explicit mode, which must agree with the relay configuration (`local` or `federated` beside a configured relay source, or `relay` without one, is a start-up error). `RelayConfig::from_env` answers `Ok(None)` when none of them is set and an error naming the variable when the set is incomplete or malformed: it never falls back to a local login.

```rust
use kirino::auth::mode::AuthMode;
use kirino::auth::relay::{mode_from_env_with, RelayConfig};

// Nothing configured: local mode, no relay.
let none = |_name: &str| None;
assert!(RelayConfig::from_env_with(none).unwrap().is_none());
assert_eq!(mode_from_env_with(none).unwrap(), AuthMode::Local);

// A complete relay set: the published discovery document validates as-is.
let env = |name: &str| match name {
    "AUTH_RELAY_ISSUER" => Some("https://auth.example".to_owned()),
    "AUTH_RELAY_CLIENT_ID" => Some("app".to_owned()),
    "AUTH_RELAY_REDIRECT_URL" => Some("https://app.example/api/auth/relay/callback".to_owned()),
    "AUTH_RELAY_RETURN_ORIGINS" => Some("https://app.example".to_owned()),
    _ => None,
};
let relay = RelayConfig::from_env_with(env).unwrap().expect("configured");
relay.login_policy().validate().unwrap();
assert_eq!(mode_from_env_with(env).unwrap(), AuthMode::Relay);
```

Credentials that are handed out once — authorization codes, device codes, recovery codes, refresh rotations — have one shared contract in `kirino::auth::store` (no in-tree consumer yet; the provider core in flight is the first). The relying-party `state` keeps its own `LoginAttemptStore`. One rule makes them safe, and it is the same rule everywhere: the claim must be atomic *and the claimer must be told whether it won*, because a `DELETE` matching zero rows is a success and "read, validate, then delete" therefore lets two racing callers both proceed. `ConsumableStore::claim` answers `Claim::Won` / `Claim::Lost` so that shape cannot be written silently. Two backends ship: `MemoryConsumableStore` (one write lock spans lookup, expiry check and removal) and, behind `store-db`, `DbConsumableStore` (the claim is one `DELETE … RETURNING`, so every replica sees the winner on its next statement).

The protocol side lives in `kirino::auth::passport::oauth` behind the `auth-oauth` feature: authorization-code with **PKCE S256 always on**, a one-time server-side `state` (`LoginAttemptStore`), the token exchange, and ID-token verification on signature, expiry, issuer, audience and nonce. kirino opens no socket — every network call goes through the `HttpFetcher` trait, which the host or a platform adapter implements — and keeps no provider-specific quirks: endpoints, the token-body encoding and the key a provider wraps its token answer in (`token_response_envelope`) are data (`ProviderMetadata`), not code paths. A provider that answers in its own transport envelope rather than RFC 6749's flat object — Feishu's `…/authen/v2/oauth/token` answers `{"code": 0, "msg": "ok", "data": {"access_token": …}}` — is described by `token_response_envelope: Some("data")`: the key is drilled into and the value inside is read as a `TokenResponse`, and a missing key or an envelope without `access_token` is refused by the same missing-field path. The envelope's own business status is not interpreted: kirino reads protocol shape only, never a vendor's result code. `finish` takes a `Callback` — the provider's query, the browser binding and the ID-token keys — and turns it into an `ExternalIdentity` keyed by the provider's stable subject, which the host then resolves to an account and signs in through `complete_login`. A one-time `state` binds the callback to an attempt, not to a browser: to close login CSRF the host starts the attempt with `begin_with_binding`, stores the binding in an httpOnly cookie and presents it in the `Callback`; an attempt bound to one browser, or started for another provider, is refused before any exchange.

The issuing side lives in `kirino::auth::provider` behind the `auth-oidc-provider` feature: the client registry (redirects are **exact match**; a public client has no secret, so PKCE is mandatory by construction), the authorize decision (the redirect is verified **first**; a refusal is reflectable only when that check passed), the code grant (a `GrantKind` separates the code and refresh lanes so one cannot be redeemed as the other), EdDSA ID tokens with a `kid`, userinfo trimmed to scope, and the discovery/JWKS documents with a `validate` that refuses off-origin endpoints and private key material. Protocol-only — a host wires it to its own router and `ConsumableStore`, and never re-derives the rules.

Logout lives in `kirino::auth::provider::logout`. "Clear the cookie" is not logout: the cascade revokes the subject's **grants first** (a refresh token that survives the first step mints a new session after the user has left), then ends the OP session, then notifies every RP with a signed back-channel token whose `aud` is that RP alone. RP-initiated logout checks that the `id_token_hint` was minted for the presenting RP (so one RP cannot log out another's user) and that the `post_logout_redirect_uri` is registered — logout is a favourite open redirect, and an unregistered target is refused, never sanitised. A `nonce` in a logout token is refused: an ID token must not be usable as one.

Proof-of-possession lives beside it. DPoP (`auth-dpop`) verifies a signed proof per request: the host's verifier must enforce `typ = dpop+jwt`, an asymmetric algorithm and a public `jwk` matching the signing key; this crate checks the method, the target (exact, without query or fragment), the age and the single-use `jti` — plus `ath` at the resource, so a captured proof cannot be paired with a different token, and `cnf.jkt` against the key so a plain bearer token is refused outright. mTLS (`auth-mtls`) binds to `x5t#S256` (base64url SHA-256 of the **DER** certificate, never the PEM text), refuses an unvalidated chain at bind time, and refuses a token whose `cnf` names a different certificate or none at all.

Service-to-service auth lives in `kirino::auth::provider::client_auth`. `private_key_jwt` verifies a client-signed assertion: `iss` **and** `sub` must both be the client id, `aud` must be the token endpoint **exactly**, the assertion lives at most five minutes, and its `jti` is spent through the single-use store — a signature check alone would accept the same assertion a thousand times inside its lifetime. `client_credentials` mints an access token whose `sub` is the client id, with no refresh token, no ID token and no `amr`: nothing was authenticated in the user sense, and `is_client_token` says so exactly (`sub == client_id`).

The device grant lives in `kirino::auth::provider::device`. A device asks for a pairing and gets a secret `device_code` and a typed `user_code`; a human opens the verification URI, types the code and decides; the device polls and gets `authorization_pending`, `slow_down` (with a grown interval), `expired_token`, `access_denied`, or tokens — exactly once. The pairing is **mutable state**, not a credential, so it has its own small `DeviceStore` SPI rather than bending `ConsumableStore`'s "a live duplicate is refused" contract; the `user_code` alphabet has no `0`/`O`, `1`/`I`/`L` or `U`, because a mistyped code is a chance to land on someone else's request.

Multi-factor lives in `kirino::auth::mfa` behind the `auth-mfa` feature. The primitives were already there (`TotpVerifier`, the WebAuthn assertion verifier, `TotpReplayGuard`, the single-use store); what this adds is the **policy** around them. A `Policy` says which factors are required and whether all or any suffice; a `Journey` folds one verified factor at a time and answers `Done { amr, acr }` or `NeedMore`. Step-up is `StepUp::judge(amr, acr, scale)`: the `acr` floor is ranked on an `AcrScale` the deployment declares, and the floor's **method set must be present in `amr`** whatever the session's `acr` claims — a stale `acr` from an earlier login never stands in for methods this session did not prove. A recovery code stands in for **one** non-password factor, never the password and never the whole remainder. Its STORE KEY is `argon2id(code, salt)` with the salt derived from the issuer's high-entropy pepper — a leaked table cannot be enumerated while the pepper stays secret, and every claim costs one argon2 (~30 ms; **rate-limit the endpoint**) — and it is consumed through `ConsumableStore::claim` **bound to the subject it was issued for**: a code typed under another account's recovery prompt is refused, and a replay is indistinguishable from an unknown code.

### Dynamic Authorization

On top of static RBAC, kirino provides a runtime risk-scoring layer inspired by NIST SP 800-207/162 and DO-178C:

```mermaid
flowchart TD
    REQ["ActionRequest<br/>(delegator + category + domain)"]
    REQ --> RISK["Compute 5-dimension risk score"]
    RISK --> D1["Trust (30%)"]
    RISK --> D2["Sensitivity (25%)"]
    RISK --> D3["Domain Scope (25%)"]
    RISK --> D4["Anomaly (10%)"]
    RISK --> D5["Delegator Type (10%)"]
    D1 & D2 & D3 & D4 & D5 --> MAP["Map risk → Autonomy Level"]
    MAP --> L0["L0: Lockdown (reject all)"]
    MAP --> L1["L1: Human approval required"]
    MAP --> L2["L2: Escalate + audit"]
    MAP --> L3["L3: Proceed with audit"]
    MAP --> L4["L4: Autonomous"]
```

Trust scores decay exponentially over time. Anomaly detection uses sliding-window z-score analysis. The arbiter supports lockdown/restore and compliance/violation feedback loops.

### Identity Types

| Identity | Description |
|----------|-------------|
| **Anonymous** | Unauthenticated visitor, minimal permissions |
| **Basic** | Standard user, starts with minimal permissions |
| **Temporary** | Time-limited account, auto-expires |
| **Service** | Service account for permission delegation |

### Built-in Roles (Default Engine)

| Role | Permissions |
|------|-------------|
| `admin` | All permissions (13 across 6 domains) |
| `operator` | agent:*, config:read, knowledge:*, container:read, system:read |
| `viewer` | agent:read, config:read, knowledge:read, container:read, system:read |
| `agent` | agent:execute, agent:read |

## Feature Flags

```toml
[features]
default = ["rbac-inmemory", "auth-password", "auth-jwt", "auth-mfa", "login-pipeline"]
rbac-core = []                     # Traits and engine only
rbac-inmemory = ["rbac-core"]      # In-memory assignment/role stores
rbac-hierarchy = ["rbac-core"]     # RBAC1 hierarchical role inheritance
rbac-constraints = ["rbac-core"]   # RBAC2 constraint models (SSD/DSD)
rbac-dynamic = ["rbac-core"]       # Dynamic risk-based authorization
rbac-full = [                      # All features enabled
    "rbac-inmemory", "rbac-hierarchy", "rbac-constraints",
    "rbac-dynamic", "auth-password", "auth-jwt", "auth-webauthn", "auth-oauth",
    "auth-mfa", "login-pipeline"
]
auth-password = ["dep:argon2"]     # Argon2 password hashing
auth-jwt = ["dep:jsonwebtoken"]    # JWT token issuance/verification
auth-webauthn = ["dep:coset", "dep:p256"]  # WebAuthn assertion/attestation verification
auth-oauth = ["dep:base64", "dep:subtle", "auth-jwt"]  # OAuth relying-party core (PKCE, state, token exchange)
auth-oidc-provider = ["auth-oauth"]  # OAuth/OIDC provider core: clients, authorize, codes, ID tokens, userinfo, discovery
auth-mfa = ["auth-password"]           # MFA orchestration: factor policies, the journey, step-up (acr/amr), recovery codes
login-pipeline = ["auth-password", "auth-mfa"]  # The login-time policies as an execution path (service::login::pipeline)
auth-dpop = ["auth-jwt", "dep:base64"]   # RFC 9449: proof-of-possession bound tokens
auth-mtls = ["dep:base64"]              # RFC 8705: certificate-bound tokens
store-db = ["dep:lacrymira", "dep:lacrymira-pg"]  # DB-backed single-use credential store (multi-replica)
ts = ["dep:ts-rs"]                 # Generate TypeScript bindings for the wire-contract types
```

## Design Philosophy

Kirino is designed to be a **pure library** consumed by downstream projects:

- ✅ Provides generic trait-based abstractions for RBAC
- ✅ Implements ANSI INCITS 359-2004 standard (RBAC0/1/2)
- ✅ Zero-dependency in-memory reference implementations
- ✅ Domain-agnostic: define your own `Subject` and `Permission` types
- ✅ Deny-override semantics for security-first access control
- ✅ Cache-aware permission checks with TTL support

It does **not** prescribe:
- ❌ Specific permission or role types (you define your own)
- ❌ Authentication UI or middleware (library-level only)
- ❌ Database schema (trait-based — bring your own backend)
- ❌ Network protocols (expose via your own API layer)

## Requirements

- Rust 1.94+ (edition 2021)
- Tokio async runtime

## The name

The name `kirino` comes from the character [Kirino](https://bluearchive.wiki/wiki/kirino) in the game [Blue Archive](https://bluearchive.jp/).

## License

Licensed under the [Synthetic Source License (SySL), Version 1.0](./LICENSE).
