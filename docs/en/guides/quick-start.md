# Quick Start

## Prerequisites
- Rust (edition 2021, stable recommended)
- A project to integrate kirino into

## Add Dependency

Add kirino to your `Cargo.toml`:

```toml
[dependencies]
kirino = "0.1"
tokio = { version = "1", features = ["full"] }
serde = { version = "1", features = ["derive"] }
```

## Define Your Permissions

```rust
use serde::{Deserialize, Serialize};
use kirino::rbac::traits::Permission;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
enum MyPermission {
    DocumentRead,
    DocumentWrite,
    UserManage,
    SystemAdmin,
}

impl Permission for MyPermission {
    fn name(&self) -> &str {
        match self {
            Self::DocumentRead => "document:read",
            Self::DocumentWrite => "document:write",
            Self::UserManage => "user:manage",
            Self::SystemAdmin => "system:admin",
        }
    }

    fn domain(&self) -> &str {
        match self {
            Self::DocumentRead | Self::DocumentWrite => "document",
            Self::UserManage => "user",
            Self::SystemAdmin => "system",
        }
    }
}
```

## Set Up the RBAC Engine

```rust
use kirino::rbac::prelude::*;

async fn build_engine() -> RbacEngine<
    StringSubject,
    MyPermission,
    SimpleRole<MyPermission>,
    InMemoryAssignmentStore<StringSubject, SimpleRole<MyPermission>, MyPermission>,
> {
    // 1. Register all known permissions
    let perm_registry = StaticPermissionRegistry::from_set(
        [MyPermission::DocumentRead, MyPermission::DocumentWrite,
         MyPermission::UserManage, MyPermission::SystemAdmin].into()
    );

    // 2. Define roles with their permission sets
    let mut role_registry = StaticRoleRegistry::new();
    role_registry.register(SimpleRole::new("admin", [MyPermission::DocumentRead,
        MyPermission::DocumentWrite, MyPermission::UserManage, MyPermission::SystemAdmin].into()));
    role_registry.register(SimpleRole::new("editor", [MyPermission::DocumentRead,
        MyPermission::DocumentWrite].into()));
    role_registry.register(SimpleRole::new("viewer", [MyPermission::DocumentRead].into()));

    // 3. Create in-memory stores
    let assignment_store = InMemoryAssignmentStore::new();
    let role_store = InMemoryRoleStore::new();

    // 4. Build the engine
    RbacEngine::new(
        Arc::new(role_registry),
        Arc::new(perm_registry),
        Arc::new(assignment_store),
    )
}
```

## Check Permissions

```rust
#[tokio::main]
async fn main() {
    let engine = build_engine().await;

    // Assign admin role to a user
    let alice = StringSubject::new("alice");
    engine.assign_role(&alice, "admin").await.unwrap();

    // Check permission
    assert!(engine.check(&alice, &MyPermission::DocumentWrite).await);
    assert!(!engine.check(&alice, &MyPermission::SystemAdmin).await);
}
```

## Use the Built-in AuthService

For a complete setup with authentication, use `AuthService`. It takes the user
store, the JWT secret and lifetime, the RBAC engine, and the role names for the
first and for later accounts:

```rust,no_run
use kirino::database::memory::InMemoryUserDatabase;
use kirino::service::login::{build_default_engine, AuthService};

let service = AuthService::new(
    InMemoryUserDatabase::new(),
    "<a-jwt-secret-of-at-least-32-bytes>",
    24,
    build_default_engine(),
    "admin",
    "viewer",
)
.unwrap();

// The first user gets "viewer" like everyone else; opt in with
// `.with_auto_admin_first_user(true)` for "admin".
service.register("admin", "<Your-Passw0rd>", None).await.unwrap();
let token = service.login("admin", "<Your-Passw0rd>").await.unwrap().token;
```

Registration validates the username and the password's strength up front, and a
login records its failures in a per-account lockout counter. To also enforce
password expiry, a second factor or a shared lockout store, switch them on with
the `with_*` builders and read `login_step` instead of `login` — see
`kirino::service::login::pipeline`.

## Verify

```bash
cargo build
cargo test
```
