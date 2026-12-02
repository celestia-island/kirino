use anyhow::Result;
use chrono::{Duration, Utc};
use std::collections::HashSet;
use uuid::Uuid;

#[cfg(feature = "rbac-constraints")]
use super::validate_dsd_with_store;
use super::{Session, SessionManager};
#[cfg(feature = "rbac-constraints")]
use crate::rbac::constraints::store::ConstraintStore;
use crate::{
    error::KirinoError,
    rbac::{
        shared::Shared,
        store::persistence::{PersistentSessionStore, SessionRow},
        traits::{AssignmentStore, Permission, Subject},
    },
};

/// Database-backed session manager: sessions and versions live in a
/// [`PersistentSessionStore`], so they survive restarts and are shared between
/// replicas.
///
/// Security semantics: unlike the in-memory manager, a session created on one
/// replica is visible to every other one, which is what makes it safe behind a
/// load balancer. It inherits the same three validity checks (expiry, version
/// staleness, roles still assigned) and delegates revocation to the store, so
/// the store's durability guarantees are the revocation guarantees.
/// [`SessionManager::revoke_all_for_subject`] on this type ends the subject's
/// stored sessions and bumps its version, without touching its role
/// assignments (see that method for the exact contract).
pub struct DbSessionManager<S, P>
where
    S: Subject,
    P: Permission,
{
    store: Shared<dyn PersistentSessionStore>,
    assignment_store: Shared<dyn AssignmentStore<S, P>>,
    #[cfg(feature = "rbac-constraints")]
    constraint_store: Option<Shared<dyn ConstraintStore>>,
    _phantom: std::marker::PhantomData<P>,
}

impl<S, P> DbSessionManager<S, P>
where
    S: Subject,
    P: Permission,
{
    /// Creates a manager over the given session store and assignment store; no
    /// constraint enforcement is configured yet.
    ///
    /// Security semantics: the session store is authoritative for whether a
    /// session exists, so a store that is unreachable makes every lookup fail
    /// (fail-closed) rather than fall back to an in-memory guess.
    pub fn new(
        store: impl PersistentSessionStore + 'static,
        assignment_store: impl AssignmentStore<S, P> + 'static,
    ) -> Self {
        Self {
            store: Shared::from_arc_unsized(std::sync::Arc::new(store)),
            assignment_store: Shared::from_arc_unsized(std::sync::Arc::new(assignment_store)),
            #[cfg(feature = "rbac-constraints")]
            constraint_store: None,
            _phantom: std::marker::PhantomData,
        }
    }

    /// Attaches a constraint store so DSD policies are enforced on session
    /// creation and role activation.
    ///
    /// Security semantics: without this call there is NO constraint
    /// enforcement - mutually exclusive roles can be active in one session - so
    /// a deployment that seeds DSD policies must wire them here or enforce the
    /// check elsewhere.
    #[cfg(feature = "rbac-constraints")]
    pub fn with_constraint_store(mut self, store: impl ConstraintStore + 'static) -> Self {
        self.constraint_store = Some(Shared::from_arc_unsized(std::sync::Arc::new(store)));
        self
    }

    /// The assignment store used to validate roles; shared, so writes through
    /// it are visible to this manager immediately.
    pub fn assignment_store(&self) -> Shared<dyn AssignmentStore<S, P>> {
        self.assignment_store.clone()
    }

    /// Whether a stored row predates the subject's current version, i.e.
    /// whether it was minted before a revocation that must no longer honour it.
    ///
    /// Security semantics: an error propagates and the caller must refuse the
    /// row (fail-closed); this never falls back to "assume current", which
    /// would resurrect exactly the sessions the bump meant to kill. The
    /// comparison is strict (`row < current`), so a session stamped with the
    /// current version - one created after the revocation, or one that has
    /// never been revoked - stays usable.
    async fn row_is_stale(&self, row: &SessionRow) -> Result<bool> {
        let subject = S::try_from_subject_id(&row.subject_id)?;
        let current = self.current_version(&subject).await?;
        Ok(row.version < current)
    }

    /// The loaded row, refused when it is stale: `Ok(None)` for a lookup,
    /// `SessionNotFound` for a mutation. Callers of the mutating methods get a
    /// typed error because a stale session is "gone" from their point of view -
    /// it is not merely expired, so `SessionExpired` would mislead.
    async fn live_row(&self, session_id: Uuid) -> Result<Option<SessionRow>> {
        let Some(row) = self.store.load_session(session_id).await? else {
            return Ok(None);
        };
        if self.row_is_stale(&row).await? {
            return Ok(None);
        }
        Ok(Some(row))
    }

    /// Asks the session store to delete expired rows and reports how many were
    /// removed.
    ///
    /// Security semantics: housekeeping only. Expiry is enforced when a
    /// session is used, so a failing or skipped cleanup cannot extend any
    /// session's life; an error here must not be read as "no sessions are
    /// expired".
    pub async fn cleanup_expired(&self) -> Result<usize> {
        self.store.cleanup_expired().await
    }
}

#[async_trait::async_trait]
impl<S, P> SessionManager<S> for DbSessionManager<S, P>
where
    S: Subject,
    P: Permission,
{
    /// Persists a new session row after filtering the requested roles against
    /// the subject's current assignments, stamped with the subject's **current**
    /// version.
    ///
    /// Failure mode: a `roles_of` error, a DSD violation or a store write error
    /// propagates and no session exists (fail-closed) - the returned session is
    /// only produced after `save_session` succeeded. Roles the subject does not
    /// hold are dropped silently, so the session can hold fewer roles than
    /// requested, never more.
    ///
    /// Security semantics: the version comes from
    /// [`current_version`](SessionManager::current_version), not a constant. A
    /// session minted after a revocation carries that revocation's version and
    /// is therefore honoured; one minted before it carries an older version and
    /// [`get_session`](SessionManager::get_session) refuses it. A hard-coded 0
    /// would make those two indistinguishable, which is how a revoked session
    /// could be reloaded and accepted.
    async fn create_session(
        &self,
        subject: &S,
        active_roles: HashSet<String>,
        ttl: Duration,
    ) -> Result<Session<S>> {
        let assigned_roles = self
            .assignment_store
            .roles_of(subject)
            .await?
            .into_iter()
            .collect::<HashSet<_>>();
        let validated_roles: HashSet<String> = active_roles
            .into_iter()
            .filter(|r| assigned_roles.contains(r))
            .collect();

        #[cfg(feature = "rbac-constraints")]
        if let Some(ref cs) = self.constraint_store {
            validate_dsd_with_store(&validated_roles, cs).await?;
        }

        // Read the version *after* the role checks: a failed creation must not
        // consume a version, and a bump landing between the read and the write
        // leaves this session one version behind, which is the fail-closed
        // direction (it is refused rather than honoured).
        let version = self.current_version(subject).await?;

        let now = Utc::now();
        let session = Session {
            id: Uuid::now_v7(),
            subject: subject.clone(),
            active_roles: validated_roles.clone(),
            context: None,
            version,
            created_at: now,
            expires_at: now + ttl,
        };

        let row = SessionRow {
            id: session.id,
            subject_id: subject.subject_id().to_string(),
            active_roles: validated_roles.into_iter().collect(),
            context: None,
            version,
            expires_at: session.expires_at,
            created_at: now,
        };
        self.store.save_session(&row).await?;

        Ok(session)
    }

    /// Activates a role in a stored session after reloading it and re-checking
    /// the subject's assignments and the DSD policies.
    ///
    /// Failure mode: an unknown session - or one whose version a revocation has
    /// invalidated - is `SessionNotFound`, an expired one is `SessionExpired`,
    /// an id that no longer parses as a subject id is an error (the row is
    /// refused rather than downgraded), the role must still be assigned
    /// (`NotFound` otherwise), and any store error propagates with the stored
    /// role list unchanged (fail-closed). Re-activating an active role is a
    /// successful no-op.
    async fn activate_role(&self, session_id: Uuid, role_name: &str) -> Result<()> {
        let row = self
            .live_row(session_id)
            .await?
            .ok_or(KirinoError::SessionNotFound)?;

        if Utc::now() > row.expires_at {
            return Err(KirinoError::SessionExpired.into());
        }

        let mut roles: HashSet<String> = row.active_roles.into_iter().collect();
        if roles.contains(role_name) {
            return Ok(());
        }

        let subject = S::try_from_subject_id(&row.subject_id).map_err(|e| {
            anyhow::anyhow!(
                "invalid subject_id '{}' in session {}: {e}",
                row.subject_id,
                session_id
            )
        })?;
        let assigned = self.assignment_store.roles_of(&subject).await?;
        let role_str = role_name.to_string();
        if !assigned.contains(&role_str) {
            return Err(KirinoError::NotFound(format!(
                "role '{role_name}' not assigned to subject"
            ))
            .into());
        }

        roles.insert(role_str);

        #[cfg(feature = "rbac-constraints")]
        if let Some(ref cs) = self.constraint_store {
            validate_dsd_with_store(&roles, cs).await?;
        }

        let roles_vec: Vec<String> = roles.into_iter().collect();
        self.store.update_roles(session_id, &roles_vec).await
    }

    /// Removes a role from a stored session. The subject's assignment is
    /// untouched, so the role can be activated again later.
    ///
    /// Failure mode: `SessionNotFound` for an unknown id (a revoked, i.e.
    /// stale, session counts as unknown here too) and `SessionExpired` for an
    /// expired one (an expired session is refused rather than edited); removing
    /// a role that is not active is a successful no-op. A store error
    /// propagates, leaving the persisted list unchanged.
    async fn deactivate_role(&self, session_id: Uuid, role_name: &str) -> Result<()> {
        let row = self
            .live_row(session_id)
            .await?
            .ok_or(KirinoError::SessionNotFound)?;

        if Utc::now() > row.expires_at {
            return Err(KirinoError::SessionExpired.into());
        }

        let mut roles: HashSet<String> = row.active_roles.into_iter().collect();
        roles.remove(role_name);

        let roles_vec: Vec<String> = roles.into_iter().collect();
        self.store.update_roles(session_id, &roles_vec).await
    }

    /// Rebuilds a session from its stored row. `Ok(None)` means no such
    /// session **or one that a revocation has invalidated**.
    ///
    /// Security semantics: the row is re-validated, not trusted. A `subject_id`
    /// that no longer parses as a subject id is an error (fail-closed) instead
    /// of a fallback principal, and a row whose version is behind the subject's
    /// current version is reported as absent - it was minted before a
    /// revocation, so from the caller's point of view it is gone. This mirrors
    /// the in-memory manager, where a revoked session is no longer in the map.
    /// The returned session may still be expired: expiry is a different check
    /// and stays the caller's, so `Session::is_expired` must still be consulted.
    async fn get_session(&self, session_id: Uuid) -> Result<Option<Session<S>>> {
        let row = self.live_row(session_id).await?;
        match row {
            Some(r) => {
                let subject = S::try_from_subject_id(&r.subject_id).map_err(|e| {
                    anyhow::anyhow!(
                        "invalid subject_id '{}' in session {}: {e}",
                        r.subject_id,
                        r.id
                    )
                })?;
                Ok(Some(Session {
                    id: r.id,
                    subject,
                    active_roles: r.active_roles.into_iter().collect(),
                    context: r.context,
                    version: r.version,
                    created_at: r.created_at,
                    expires_at: r.expires_at,
                }))
            }
            None => Ok(None),
        }
    }

    /// Deletes the stored session row. Idempotent: deleting an unknown or
    /// already-deleted session succeeds, so the result does not prove the
    /// session existed. This is the logout path, so its durability is the
    /// point at which the session stops being honoured.
    async fn destroy_session(&self, session_id: Uuid) -> Result<()> {
        self.store.delete_session(session_id).await
    }

    /// Ends every session of the subject and reports how many session rows
    /// were deleted.
    ///
    /// Security semantics: this is a session kill switch, not an authority
    /// change - the subject's role assignments, grants and denies are not
    /// touched, so it is reversible by signing in again and re-activating the
    /// same roles. Two effects, both required, applied by the store in one
    /// transaction when it can:
    ///
    /// 1. the subject's session rows are deleted, so the sessions are
    ///    unreachable by id;
    /// 2. the subject's version advances, so a session the caller already holds
    ///    - in another replica's memory, or reloaded from a row that predates
    ///    this call - is stale. [`get_session`](SessionManager::get_session)
    ///    refuses it from then on, which is what makes the revocation reach
    ///    sessions that are no longer in the table to be deleted.
    ///
    /// The counter lives in a subject-anchored table, not on the session rows:
    /// storing it on the rows would delete it in step 1 and silently turn this
    /// method into a no-op for exactly the sessions it exists to kill.
    ///
    /// Failure mode: an error from either step propagates and the caller must
    /// treat the revocation as NOT done - in particular it must not read `Err`
    /// as "nothing to revoke". A store that cannot revoke by subject returns an
    /// error from its default rather than reporting `Ok(0)`.
    async fn revoke_all_for_subject(&self, subject: &S) -> Result<usize> {
        let subject_id = subject.subject_id();
        let current = self.current_version(subject).await?;
        let next = current.wrapping_add(1);
        let ended = self
            .store
            .end_sessions_and_bump_version(subject_id, next)
            .await?;
        Ok(ended)
    }

    /// Reads the subject's current version; 0 only when no version has ever been
    /// recorded for that subject.
    ///
    /// Security semantics: this is the reference value a session's own version
    /// is compared against, so a store that cannot answer makes the comparison
    /// impossible - the error propagates and the caller must deny rather than
    /// assume 0, which would resurrect sessions invalidated by an earlier bump.
    /// The value must survive the deletion of the subject's session rows; see
    /// [`load_session_metadata`](PersistentSessionStore::load_session_metadata)
    /// for why a store that derives it from those rows breaks precisely when it
    /// is needed.
    async fn current_version(&self, subject: &S) -> Result<u64> {
        let session = self
            .store
            .load_session_metadata(subject.subject_id())
            .await?;
        Ok(session.map(|s| s.version).unwrap_or(0))
    }

    /// Persists `current + 1` and returns it, making every session that carries
    /// an older version stale. The write is delegated to the store and must be
    /// durable before the caller treats the revocation as effective; the
    /// counter wraps on overflow (`wrapping_add`).
    async fn bump_version_for_subject(&self, subject: &S) -> Result<u64> {
        let current = self.current_version(subject).await?;
        let next = current.wrapping_add(1);
        self.store.bump_version(subject.subject_id(), next).await?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    //! Tests for the DB-backed manager that need no database.
    //!
    //! `revoke_all_for_subject` is the one method whose contract is easy to get
    //! wrong in a way no compiler notices - the store is behind a trait, so a
    //! wrong implementation still compiles and still reports success. These
    //! tests pin the contract against a spy store: the subject's sessions end,
    //! its version moves, and its role assignments are left alone.

    use std::{
        collections::{HashMap, HashSet},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    use anyhow::Result;
    use chrono::{Duration, Utc};
    use lacrymira_pg::PgExecutor;
    use uuid::Uuid;

    use super::DbSessionManager;
    use crate::{
        database::{
            db_session::DbSessionStore,
            pg_test_support::{connect, pg_guard, setup_schema},
        },
        rbac::{
            session::SessionManager,
            store::persistence::{PersistentSessionStore, SessionRow},
            subject::StringSubject,
            traits::{AssignmentStore, Subject},
        },
        test_utils::TestPerm,
    };

    /// An in-memory [`PersistentSessionStore`] that can also count the
    /// assignment-side calls, so a passing test proves the revocation never
    /// touched them.
    ///
    /// `end_sessions_for_subject` is implemented for the "store that can do
    /// bulk revocation" case; `bulk_capable = false` leaves it to the trait's
    /// fail-closed default, which is the "store implemented before bulk
    /// revocation existed" case.
    /// An in-memory [`PersistentSessionStore`] that mirrors the real store's
    /// shape: rows in one map and the subject versions in a **separate** map.
    ///
    /// The separation is load-bearing for these tests. An implementation that
    /// keeps the counter on the rows (as an earlier version of this double did)
    /// deletes the counter together with the rows and then happily reports the
    /// revocation as successful - so the double would reproduce the bug instead
    /// of catching it.
    #[derive(Default)]
    struct SpyStore {
        rows: Mutex<HashMap<Uuid, SessionRow>>,
        versions: Mutex<HashMap<String, u64>>,
        bulk_capable: bool,
    }

    impl SpyStore {
        fn new(bulk_capable: bool) -> Self {
            Self {
                rows: Mutex::new(HashMap::new()),
                versions: Mutex::new(HashMap::new()),
                bulk_capable,
            }
        }

        fn seed(&self, subject_id: &str, version: u64) -> Uuid {
            let id = Uuid::now_v7();
            let now = Utc::now();
            self.rows.lock().unwrap().insert(
                id,
                SessionRow {
                    id,
                    subject_id: subject_id.to_string(),
                    active_roles: vec!["admin".to_string()],
                    context: None,
                    version,
                    expires_at: now + Duration::hours(1),
                    created_at: now,
                },
            );
            id
        }

        /// The subject's anchored version, as the real store's
        /// `load_session_metadata` would report it.
        fn anchored_version(&self, subject_id: &str) -> Option<u64> {
            self.versions.lock().unwrap().get(subject_id).copied()
        }

        fn set_anchor(&self, subject_id: &str, version: u64) {
            let mut versions = self.versions.lock().unwrap();
            let entry = versions.entry(subject_id.to_string()).or_insert(0);
            *entry = (*entry).max(version);
        }

        fn subject_row_count(&self, subject_id: &str) -> usize {
            self.rows
                .lock()
                .unwrap()
                .values()
                .filter(|r| r.subject_id == subject_id)
                .count()
        }
    }

    #[async_trait::async_trait]
    impl PersistentSessionStore for SpyStore {
        async fn save_session(&self, row: &SessionRow) -> Result<()> {
            self.rows.lock().unwrap().insert(row.id, row.clone());
            Ok(())
        }

        async fn load_session(&self, id: Uuid) -> Result<Option<SessionRow>> {
            Ok(self.rows.lock().unwrap().get(&id).cloned())
        }

        async fn delete_session(&self, id: Uuid) -> Result<()> {
            self.rows.lock().unwrap().remove(&id);
            Ok(())
        }

        async fn update_roles(&self, id: Uuid, active_roles: &[String]) -> Result<()> {
            let mut rows = self.rows.lock().unwrap();
            let row = rows
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("session {id} not found"))?;
            row.active_roles = active_roles.to_vec();
            Ok(())
        }

        async fn cleanup_expired(&self) -> Result<usize> {
            let now = Utc::now();
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|_, r| r.expires_at > now);
            Ok(before - rows.len())
        }

        async fn load_session_metadata(&self, subject_id: &str) -> Result<Option<SessionRow>> {
            let anchored = self.anchored_version(subject_id);
            Ok(self
                .rows
                .lock()
                .unwrap()
                .values()
                .filter(|r| r.subject_id == subject_id)
                .max_by_key(|r| r.created_at)
                .cloned()
                .map(|mut row| {
                    row.version = anchored.unwrap_or(row.version);
                    row
                })
                .or_else(|| {
                    anchored.map(|version| SessionRow {
                        id: Uuid::nil(),
                        subject_id: subject_id.to_string(),
                        active_roles: Vec::new(),
                        context: None,
                        version,
                        expires_at: chrono::DateTime::<Utc>::MIN_UTC,
                        created_at: chrono::DateTime::<Utc>::MIN_UTC,
                    })
                }))
        }

        async fn bump_version(&self, subject_id: &str, version: u64) -> Result<()> {
            // Mirrors the SQL store: the counter is anchored per subject and
            // never moves backwards, so deleting the rows cannot erase it.
            self.set_anchor(subject_id, version);
            Ok(())
        }

        async fn end_sessions_for_subject(&self, subject_id: &str) -> Result<usize> {
            if !self.bulk_capable {
                // Deliberately delegate to the trait default.
                return Err(anyhow::anyhow!("bulk revocation not supported"));
            }
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|_, r| r.subject_id != subject_id);
            Ok(before - rows.len())
        }

        async fn end_sessions_and_bump_version(
            &self,
            subject_id: &str,
            version: u64,
        ) -> Result<usize> {
            if !self.bulk_capable {
                return Err(anyhow::anyhow!("bulk revocation not supported"));
            }
            // One "transaction": the rows go and the anchor advances together.
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|_, r| r.subject_id != subject_id);
            let ended = before - rows.len();
            drop(rows);
            self.set_anchor(subject_id, version);
            Ok(ended)
        }
    }

    /// `Shared<dyn PersistentSessionStore>` needs a sized handle; keep a
    /// concrete one so a test can inspect the rows after handing the store to
    /// a manager.
    struct SpyStoreHandle(Arc<SpyStore>);

    #[async_trait::async_trait]
    impl PersistentSessionStore for SpyStoreHandle {
        async fn save_session(&self, row: &SessionRow) -> Result<()> {
            self.0.save_session(row).await
        }

        async fn load_session(&self, id: Uuid) -> Result<Option<SessionRow>> {
            self.0.load_session(id).await
        }

        async fn delete_session(&self, id: Uuid) -> Result<()> {
            self.0.delete_session(id).await
        }

        async fn update_roles(&self, id: Uuid, active_roles: &[String]) -> Result<()> {
            self.0.update_roles(id, active_roles).await
        }

        async fn cleanup_expired(&self) -> Result<usize> {
            self.0.cleanup_expired().await
        }

        async fn load_session_metadata(&self, subject_id: &str) -> Result<Option<SessionRow>> {
            self.0.load_session_metadata(subject_id).await
        }

        async fn bump_version(&self, subject_id: &str, version: u64) -> Result<()> {
            self.0.bump_version(subject_id, version).await
        }

        async fn end_sessions_for_subject(&self, subject_id: &str) -> Result<usize> {
            self.0.end_sessions_for_subject(subject_id).await
        }

        async fn end_sessions_and_bump_version(
            &self,
            subject_id: &str,
            version: u64,
        ) -> Result<usize> {
            self.0
                .end_sessions_and_bump_version(subject_id, version)
                .await
        }
    }

    /// A store that implements only the methods the trait has always required:
    /// both bulk-revocation methods fall through to their defaults. This is
    /// what a host's pre-existing `PersistentSessionStore` compiles to, so its
    /// behaviour is part of the contract.
    struct BareStoreHandle(Arc<SpyStore>);

    #[async_trait::async_trait]
    impl PersistentSessionStore for BareStoreHandle {
        async fn save_session(&self, row: &SessionRow) -> Result<()> {
            self.0.save_session(row).await
        }

        async fn load_session(&self, id: Uuid) -> Result<Option<SessionRow>> {
            self.0.load_session(id).await
        }

        async fn delete_session(&self, id: Uuid) -> Result<()> {
            self.0.delete_session(id).await
        }

        async fn update_roles(&self, id: Uuid, active_roles: &[String]) -> Result<()> {
            self.0.update_roles(id, active_roles).await
        }

        async fn cleanup_expired(&self) -> Result<usize> {
            self.0.cleanup_expired().await
        }

        async fn load_session_metadata(&self, subject_id: &str) -> Result<Option<SessionRow>> {
            self.0.load_session_metadata(subject_id).await
        }

        async fn bump_version(&self, subject_id: &str, version: u64) -> Result<()> {
            self.0.bump_version(subject_id, version).await
        }
    }

    /// An [`AssignmentStore`] over fixed roles that counts every `revoke_role`
    /// call instead of performing it.
    #[derive(Default)]
    struct CountingAssignmentStore {
        roles: Mutex<HashMap<String, Vec<String>>>,
        revoke_calls: AtomicUsize,
    }

    impl CountingAssignmentStore {
        fn with_roles(pairs: &[(&str, &[&str])]) -> Arc<Self> {
            let store = Arc::new(Self::default());
            {
                let mut roles_map = store.roles.lock().unwrap();
                for (subject, roles) in pairs {
                    roles_map.insert(
                        (*subject).to_string(),
                        roles.iter().map(|r| (*r).to_string()).collect(),
                    );
                }
            }
            store
        }

        fn revoke_calls(&self) -> usize {
            self.revoke_calls.load(Ordering::SeqCst)
        }

        fn roles_of_subject(&self, subject_id: &str) -> Option<Vec<String>> {
            self.roles.lock().unwrap().get(subject_id).cloned()
        }
    }

    /// `Shared<dyn AssignmentStore>` needs a sized handle; keep a concrete
    /// one the test can also inspect.
    struct AssignmentStoreHandle(Arc<CountingAssignmentStore>);

    #[async_trait::async_trait]
    impl AssignmentStore<StringSubject, TestPerm> for AssignmentStoreHandle {
        async fn assign_role(&self, subject: &StringSubject, role_name: &str) -> Result<()> {
            let _ = (subject, role_name);
            Ok(())
        }

        async fn revoke_role(&self, subject: &StringSubject, role_name: &str) -> Result<()> {
            let _ = (subject, role_name);
            self.0.revoke_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn roles_of(&self, subject: &StringSubject) -> Result<Vec<String>> {
            Ok(self
                .0
                .roles_of_subject(subject.subject_id())
                .unwrap_or_default())
        }

        async fn subjects_with_role(&self, role_name: &str) -> Result<Vec<String>> {
            Ok(self
                .0
                .roles
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, roles)| roles.iter().any(|r| r == role_name))
                .map(|(subject, _)| subject.clone())
                .collect())
        }

        async fn extra_permissions(&self, subject: &StringSubject) -> Result<HashSet<TestPerm>> {
            let _ = subject;
            Ok(HashSet::new())
        }

        async fn set_extra_permissions(
            &self,
            subject: &StringSubject,
            perms: HashSet<TestPerm>,
        ) -> Result<()> {
            let _ = (subject, perms);
            Ok(())
        }

        async fn denied_permissions(&self, subject: &StringSubject) -> Result<HashSet<TestPerm>> {
            let _ = subject;
            Ok(HashSet::new())
        }

        async fn set_denied_permissions(
            &self,
            subject: &StringSubject,
            perms: HashSet<TestPerm>,
        ) -> Result<()> {
            let _ = (subject, perms);
            Ok(())
        }
    }

    /// The trait's bulk method must not be a silent no-op: a store written
    /// before it existed has to make `revoke_all_for_subject` fail loudly
    /// rather than report a revocation that never happened.
    #[tokio::test]
    async fn default_end_sessions_for_subject_fails_closed() {
        let spy = Arc::new(SpyStore::new(false));
        let subject = StringSubject::new("user1");
        spy.seed("user1", 0);
        let manager = DbSessionManager::<_, TestPerm>::new(
            SpyStoreHandle(spy.clone()),
            AssignmentStoreHandle(CountingAssignmentStore::with_roles(&[(
                "user1",
                &["admin"],
            )])),
        );

        let result = manager.revoke_all_for_subject(&subject).await;
        let error = result.expect_err(
            "a store without bulk revocation must fail the revocation, not report success",
        );
        assert!(
            error.to_string().contains("bulk revocation not supported"),
            "the error must name the missing capability: {error}"
        );
        assert_eq!(
            spy.subject_row_count("user1"),
            1,
            "a failed revocation must not half-apply"
        );
    }

    /// A store that implements **neither** bulk half must make the revocation
    /// fail, not report a success that never happened.
    #[tokio::test]
    async fn revoke_all_for_subject_fails_closed_when_the_store_cannot_do_it() {
        let spy = Arc::new(SpyStore::new(false));
        spy.seed("user1", 0);
        let manager = DbSessionManager::<_, TestPerm>::new(
            BareStoreHandle(spy.clone()),
            AssignmentStoreHandle(CountingAssignmentStore::with_roles(&[(
                "user1",
                &["admin"],
            )])),
        );

        let error = manager
            .revoke_all_for_subject(&StringSubject::new("user1"))
            .await
            .expect_err("a store with no bulk revocation must fail the revocation");
        assert!(
            error.to_string().contains("cannot end the sessions"),
            "the error must name the missing capability: {error}"
        );
        assert_eq!(
            spy.subject_row_count("user1"),
            1,
            "a failed revocation must not half-apply"
        );
    }

    /// The kill switch ends that subject's sessions, bumps its version, and
    /// leaves every other subject - and every role assignment - alone.
    #[tokio::test]
    async fn revoke_all_for_subject_ends_sessions_and_keeps_assignments() {
        let spy = Arc::new(SpyStore::new(true));
        let first = spy.seed("user1", 0);
        let second = spy.seed("user1", 0);
        let other = spy.seed("user2", 5);
        let assignments = CountingAssignmentStore::with_roles(&[
            ("user1", &["admin", "viewer"]),
            ("user2", &["viewer"]),
        ]);
        let manager = DbSessionManager::<_, TestPerm>::new(
            SpyStoreHandle(spy.clone()),
            AssignmentStoreHandle(assignments.clone()),
        );
        let subject = StringSubject::new("user1");

        let ended = manager
            .revoke_all_for_subject(&subject)
            .await
            .expect("revoke_all_for_subject");

        assert_eq!(ended, 2, "both of the subject's sessions must be ended");
        assert_eq!(spy.subject_row_count("user1"), 0);
        assert_eq!(
            spy.subject_row_count("user2"),
            1,
            "another subject's session must survive the revocation"
        );
        assert_eq!(
            spy.load_session(other).await.unwrap().unwrap().version,
            5,
            "another subject's version must not move"
        );
        assert_eq!(
            spy.anchored_version("user1"),
            Some(1),
            "the subject's anchor must advance even though every one of its rows was deleted"
        );
        assert!(
            manager.get_session(first).await.unwrap().is_none()
                && manager.get_session(second).await.unwrap().is_none(),
            "the ended sessions must not load"
        );
        assert_eq!(
            spy.anchored_version("user2"),
            None,
            "an unrelated subject's anchor must not be created"
        );
        assert_eq!(
            assignments.revoke_calls(),
            0,
            "revoke_all_for_subject must not touch role assignments"
        );
        assert_eq!(
            assignments.roles_of_subject("user1"),
            Some(vec!["admin".to_string(), "viewer".to_string()]),
            "the subject keeps its assignments"
        );
    }

    /// A subject with no sessions (already revoked, or never signed in) is a
    /// success that ends nothing, not an error.
    #[tokio::test]
    async fn revoke_all_for_subject_without_sessions_reports_zero() {
        let spy = Arc::new(SpyStore::new(true));
        let manager = DbSessionManager::<_, TestPerm>::new(
            SpyStoreHandle(spy),
            AssignmentStoreHandle(CountingAssignmentStore::with_roles(&[(
                "user1",
                &["admin"],
            )])),
        );

        let ended = manager
            .revoke_all_for_subject(&StringSubject::new("user1"))
            .await
            .expect("revoke_all_for_subject");
        assert_eq!(ended, 0);
    }

    /// Builds a manager over the real PostgreSQL store plus a counting
    /// assignment store, on a database whose tables are emptied.
    async fn pg_manager(
        assignments: Arc<CountingAssignmentStore>,
    ) -> DbSessionManager<StringSubject, TestPerm> {
        let conn = connect().await;
        setup_schema(&conn).await;
        DbSessionManager::<_, TestPerm>::new(
            DbSessionStore::new(conn),
            AssignmentStoreHandle(assignments),
        )
    }

    fn session_row(subject_id: &str, version: u64) -> SessionRow {
        let now = Utc::now();
        SessionRow {
            id: Uuid::now_v7(),
            subject_id: subject_id.to_string(),
            active_roles: vec!["admin".to_string()],
            context: None,
            version,
            expires_at: now + Duration::hours(1),
            created_at: now,
        }
    }

    /// (a) The subject's version must be recorded somewhere that is
    /// independent of its session rows: after a revocation the subject has no
    /// rows at all, and a **different** store instance must still read a
    /// version above 0. This is the failure mode the reviewers found - the
    /// counter was written onto the rows, then the rows were deleted, so it read
    /// back as 0 and an already-held session (`version == 0`) compared as
    /// current.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see the db_session module docs)"]
    async fn pg_revoke_keeps_the_version_when_the_subject_has_no_rows_left() {
        let _guard = pg_guard().await;
        let url = crate::database::pg_test_support::database_url();
        let assignments = CountingAssignmentStore::with_roles(&[("user1", &["admin"])]);
        let manager = pg_manager(assignments).await;
        let subject = StringSubject::new("user1");
        manager
            .create_session(
                &subject,
                HashSet::from(["admin".to_string()]),
                Duration::hours(1),
            )
            .await
            .expect("create_session");

        let ended = manager
            .revoke_all_for_subject(&subject)
            .await
            .expect("revoke_all_for_subject");
        assert_eq!(ended, 1, "the session row must be deleted");

        // No `rbac_sessions` row survives; the anchor is the whole answer.
        let fresh =
            DbSessionStore::new(PgExecutor::connect(&url).await.expect("second connection"));
        let anchored = fresh
            .load_session_metadata("user1")
            .await
            .expect("load_session_metadata")
            .expect("the anchor must survive the deleted rows");
        assert!(
            anchored.version > 0,
            "a revocation must leave a version above 0 even with zero session rows, got {}",
            anchored.version
        );
        assert_eq!(
            manager.current_version(&subject).await.unwrap(),
            anchored.version
        );
    }

    /// (b) A session created before the revocation is refused afterwards:
    /// `get_session` reports it as gone and the mutating methods error. Without
    /// this, a caller that reloads by id and forgets to compare versions keeps
    /// a revoked session alive.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see the db_session module docs)"]
    async fn pg_revoke_invalidates_a_session_created_before_it() {
        let _guard = pg_guard().await;
        let assignments = CountingAssignmentStore::with_roles(&[("user1", &["admin", "viewer"])]);
        let manager = pg_manager(assignments).await;
        let subject = StringSubject::new("user1");

        let session = manager
            .create_session(
                &subject,
                HashSet::from(["admin".to_string()]),
                Duration::hours(1),
            )
            .await
            .expect("create_session");
        assert!(
            manager.get_session(session.id).await.unwrap().is_some(),
            "the session is usable before the revocation"
        );

        manager
            .revoke_all_for_subject(&subject)
            .await
            .expect("revoke_all_for_subject");

        assert!(
            manager.get_session(session.id).await.unwrap().is_none(),
            "a session minted before the revocation must be refused afterwards"
        );
        assert!(
            manager.activate_role(session.id, "viewer").await.is_err(),
            "activating a role on a revoked session must fail"
        );
        assert!(
            manager.deactivate_role(session.id, "admin").await.is_err(),
            "deactivating a role on a revoked session must fail"
        );
    }

    /// (c) A session created after the revocation is minted at the subject's
    /// current version and is therefore accepted - the kill switch must not
    /// lock the subject out of signing in again.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see the db_session module docs)"]
    async fn pg_session_created_after_a_revocation_is_accepted() {
        let _guard = pg_guard().await;
        let assignments = CountingAssignmentStore::with_roles(&[("user1", &["admin"])]);
        let manager = pg_manager(assignments).await;
        let subject = StringSubject::new("user1");

        manager
            .revoke_all_for_subject(&subject)
            .await
            .expect("revoke_all_for_subject");
        let current = manager.current_version(&subject).await.unwrap();
        assert!(current > 0, "the revocation must have bumped the anchor");

        let fresh = manager
            .create_session(
                &subject,
                HashSet::from(["admin".to_string()]),
                Duration::hours(1),
            )
            .await
            .expect("create_session");
        assert_eq!(
            fresh.version, current,
            "a session created after the revocation must carry the current version"
        );
        let reloaded = manager
            .get_session(fresh.id)
            .await
            .unwrap()
            .expect("a session minted at the current version must be accepted");
        assert_eq!(reloaded.version, current);
    }

    /// (d) D2 end to end: a bump with **no** rows deleted must still invalidate
    /// a session the caller already holds. This is the case the "delete the
    /// rows" half cannot cover, and the reason the version has to be anchored.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see the db_session module docs)"]
    async fn pg_bump_version_alone_invalidates_an_existing_session() {
        let _guard = pg_guard().await;
        let assignments = CountingAssignmentStore::with_roles(&[("user1", &["admin"])]);
        let manager = pg_manager(assignments).await;
        let subject = StringSubject::new("user1");

        let session = manager
            .create_session(
                &subject,
                HashSet::from(["admin".to_string()]),
                Duration::hours(1),
            )
            .await
            .expect("create_session");
        let before = manager.get_session(session.id).await.unwrap();
        assert!(before.is_some(), "the session is live to begin with");

        let bumped = manager
            .bump_version_for_subject(&subject)
            .await
            .expect("bump_version_for_subject");
        assert_eq!(bumped, session.version.wrapping_add(1));

        // The row is still there - `destroy_session` was never called - so the
        // refusal below can only come from the version comparison.
        assert!(
            manager.get_session(session.id).await.unwrap().is_none(),
            "a bump must invalidate an already-created session even though its row still exists"
        );
        assert!(manager.activate_role(session.id, "admin").await.is_err());
    }

    /// The kill switch's own contract on real PostgreSQL: the subject's rows
    /// go, another subject's rows stay, the subject's anchor advances, and the
    /// assignment store is never asked to revoke anything.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see the db_session module docs)"]
    async fn pg_revoke_all_for_subject_ends_rows_and_keeps_assignments() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;
        let store = DbSessionStore::new(conn);

        let mine_one = session_row("user1", 0);
        let mine_two = session_row("user1", 0);
        let theirs = session_row("user2", 4);
        let bystander = session_row("user3", 0);
        for r in [&mine_one, &mine_two, &theirs, &bystander] {
            store.save_session(r).await.expect("save_session");
        }

        let assignments = CountingAssignmentStore::with_roles(&[
            ("user1", &["admin", "viewer"]),
            ("user2", &["viewer"]),
        ]);
        let manager = DbSessionManager::<_, TestPerm>::new(
            DbSessionStore::new(connect().await),
            AssignmentStoreHandle(assignments.clone()),
        );
        let subject = StringSubject::new("user1");
        assert_eq!(manager.current_version(&subject).await.unwrap(), 0);

        let ended = manager
            .revoke_all_for_subject(&subject)
            .await
            .expect("revoke_all_for_subject");

        assert_eq!(ended, 2, "both of the subject's rows must be deleted");
        assert!(store.load_session(mine_one.id).await.unwrap().is_none());
        assert!(store.load_session(mine_two.id).await.unwrap().is_none());
        assert_eq!(
            store
                .load_session(theirs.id)
                .await
                .unwrap()
                .expect("another subject's session must survive")
                .version,
            4,
            "another subject's version must not move"
        );
        assert_eq!(
            store
                .load_session(bystander.id)
                .await
                .unwrap()
                .expect("an unrelated subject's session must survive")
                .version,
            0,
            "an unrelated subject's anchor must not be bumped"
        );
        assert_eq!(
            manager.current_version(&subject).await.unwrap(),
            1,
            "the subject's anchor must advance even though its rows are gone"
        );
        assert_eq!(
            assignments.revoke_calls(),
            0,
            "revoke_all_for_subject must not touch role assignments"
        );
        assert_eq!(
            assignments.roles_of_subject("user1"),
            Some(vec!["admin".to_string(), "viewer".to_string()])
        );
    }
}
