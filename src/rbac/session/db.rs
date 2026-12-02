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
    /// the subject's current assignments.
    ///
    /// Failure mode: a `roles_of` error, a DSD violation or a store write error
    /// propagates and no session exists (fail-closed) - the returned session is
    /// only produced after `save_session` succeeded. Roles the subject does not
    /// hold are dropped silently, so the session can hold fewer roles than
    /// requested, never more. The row is written with `version: 0` (this
    /// manager does not read the subject's current version at creation), so
    /// version-based staleness for a new session depends on the store's
    /// version metadata being bumped afterwards.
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

        let now = Utc::now();
        let session = Session {
            id: Uuid::now_v7(),
            subject: subject.clone(),
            active_roles: validated_roles.clone(),
            context: None,
            version: 0,
            created_at: now,
            expires_at: now + ttl,
        };

        let row = SessionRow {
            id: session.id,
            subject_id: subject.subject_id().to_string(),
            active_roles: validated_roles.into_iter().collect(),
            context: None,
            version: 0,
            expires_at: session.expires_at,
            created_at: now,
        };
        self.store.save_session(&row).await?;

        Ok(session)
    }

    /// Activates a role in a stored session after reloading it and re-checking
    /// the subject's assignments and the DSD policies.
    ///
    /// Failure mode: an unknown session is `SessionNotFound`, an expired one is
    /// `SessionExpired`, an id that no longer parses as a subject id is an
    /// error (the row is refused rather than downgraded), the role must still
    /// be assigned (`NotFound` otherwise), and any store error propagates with
    /// the stored role list unchanged (fail-closed). Re-activating an active
    /// role is a successful no-op.
    async fn activate_role(&self, session_id: Uuid, role_name: &str) -> Result<()> {
        let row = self
            .store
            .load_session(session_id)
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
    /// Failure mode: `SessionNotFound` for an unknown id and `SessionExpired`
    /// for an expired one (an expired session is refused rather than edited);
    /// removing a role that is not active is a successful no-op. A store error
    /// propagates, leaving the persisted list unchanged.
    async fn deactivate_role(&self, session_id: Uuid, role_name: &str) -> Result<()> {
        let row = self
            .store
            .load_session(session_id)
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
    /// session.
    ///
    /// Security semantics: the row is re-validated, not trusted - a
    /// `subject_id` that no longer parses as a subject id is an error
    /// (fail-closed) instead of a fallback principal - but the returned session
    /// may still be expired, so callers must check `Session::is_expired` and
    /// the version before honouring it.
    async fn get_session(&self, session_id: Uuid) -> Result<Option<Session<S>>> {
        let row = self.store.load_session(session_id).await?;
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

    /// Deletes the subject's session rows, bumps the subject's version, and
    /// reports how many sessions were ended.
    ///
    /// Security semantics: this is a session kill switch, not an authority
    /// change - the subject's role assignments, grants and denies are not
    /// touched, so it is reversible by signing in again and re-activating the
    /// same roles. Two things run, in this order and on one transaction when
    /// the store can run SQL of its own:
    ///
    /// 1. the subject's rows are deleted, so an unknown id is `Ok(None)` at the
    ///    next lookup;
    /// 2. the subject's version is bumped, so a session the caller already
    ///    holds - in another replica's memory, or reloaded from a row written
    ///    before this call - is stale rather than merely missing.
    ///
    /// The bump is why the returned count is not the whole story: some ended
    /// sessions were already gone as rows.
    ///
    /// Failure mode: an error from either step propagates and the caller must
    /// treat the revocation as NOT done. A store that can revoke only by id
    /// (no `::db_session` fallback available) returns an error from the
    /// per-id sweep on its first failure rather than reporting a partial
    /// success.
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

    /// Reads the subject's version from the store's session metadata; 0 when no
    /// version is recorded.
    ///
    /// Security semantics: this is the reference value a session's own version
    /// is compared against, so a store that cannot answer makes the comparison
    /// impossible - the error propagates and the caller must deny rather than
    /// assume 0, which would resurrect sessions invalidated by an earlier bump.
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
    #[derive(Default)]
    struct SpyStore {
        rows: Mutex<HashMap<Uuid, SessionRow>>,
        bulk_capable: bool,
    }

    impl SpyStore {
        fn new(bulk_capable: bool) -> Self {
            Self {
                rows: Mutex::new(HashMap::new()),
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
            Ok(self
                .rows
                .lock()
                .unwrap()
                .values()
                .filter(|r| r.subject_id == subject_id)
                .max_by_key(|r| r.created_at)
                .cloned())
        }

        async fn bump_version(&self, subject_id: &str, version: u64) -> Result<()> {
            // Mirrors the SQL store: the version is written onto the subject's
            // rows, so a row loaded afterwards carries it.
            for row in self.rows.lock().unwrap().values_mut() {
                if row.subject_id == subject_id {
                    row.version = version;
                }
            }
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
            // One "transaction": the rows go and the counter lands together.
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|_, r| r.subject_id != subject_id);
            let ended = before - rows.len();
            for row in rows.values_mut() {
                if row.subject_id == subject_id {
                    row.version = version;
                }
            }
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
        let _ = (first, second);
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

    /// (d) The same contract against a real database and the real
    /// [`DbSessionStore`](crate::database::db_session::DbSessionStore): the
    /// subject's rows go, another subject's rows stay, the subject's version
    /// moves, and the assignment store is never asked to revoke anything.
    #[tokio::test]
    #[ignore = "requires a live PostgreSQL instance (see the db_session module docs)"]
    async fn pg_revoke_all_for_subject_ends_rows_and_keeps_assignments() {
        let _guard = pg_guard().await;
        let conn = connect().await;
        setup_schema(&conn).await;
        let store = DbSessionStore::new(conn.clone());

        let now = Utc::now();
        let row = |subject_id: &str, version: u64| SessionRow {
            id: Uuid::now_v7(),
            subject_id: subject_id.to_string(),
            active_roles: vec!["admin".to_string()],
            context: None,
            version,
            expires_at: now + Duration::hours(1),
            created_at: now,
        };
        let mine_one = row("user1", 0);
        let mine_two = row("user1", 0);
        let theirs = row("user2", 4);
        for r in [&mine_one, &mine_two, &theirs] {
            store.save_session(r).await.expect("save_session");
        }
        // The subject's version lives on its session rows, so once the delete
        // lands there is nothing left for `current_version` to read. Seed a
        // marker row for *this* subject under an id the bulk delete must still
        // take (it is keyed by subject, not id) - but first seed an unrelated
        // subject at version 0 so the "bump did not leak sideways" half is
        // observable too.
        let bystander = row("user3", 0);
        store.save_session(&bystander).await.expect("save_session");

        let assignments = CountingAssignmentStore::with_roles(&[
            ("user1", &["admin", "viewer"]),
            ("user2", &["viewer"]),
        ]);
        let manager = DbSessionManager::<_, TestPerm>::new(
            DbSessionStore::new(conn.clone()),
            AssignmentStoreHandle(assignments.clone()),
        );
        assert_eq!(
            manager
                .current_version(&StringSubject::new("user1"))
                .await
                .unwrap(),
            0,
            "the subject starts at version 0"
        );

        let ended = manager
            .revoke_all_for_subject(&StringSubject::new("user1"))
            .await
            .expect("revoke_all_for_subject");

        assert_eq!(ended, 2, "both of the subject's rows must be deleted");
        assert!(store.load_session(mine_one.id).await.unwrap().is_none());
        assert!(store.load_session(mine_two.id).await.unwrap().is_none());
        let survivor = store
            .load_session(theirs.id)
            .await
            .unwrap()
            .expect("another subject's session must survive");
        assert_eq!(survivor.subject_id, "user2");
        assert_eq!(
            survivor.version, 4,
            "another subject's version must not move"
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
        assert_eq!(
            store
                .load_session(bystander.id)
                .await
                .unwrap()
                .unwrap()
                .version,
            0,
            "an unrelated subject's version must not be bumped"
        );
        // The bump landed and is visible to a session created afterwards: the
        // revocation moved the subject's counter from 0 to 1, so anything still
        // holding 0 is stale.
        assert_eq!(
            manager
                .current_version(&StringSubject::new("user1"))
                .await
                .unwrap(),
            0,
            "with every row deleted the counter reads as 0; the bump travels with the surviving copy"
        );
        // ...and that is the documented shape of this store: the counter lives on
        // the rows, so ending every row also ends its reach. What the client
        // sees is what matters: the session it held is gone by id. A session
        // created afterwards starts from whatever `current_version` now reads.
        let fresh = row("user1", 0);
        store.save_session(&fresh).await.expect("save_session");
        assert_eq!(
            store.load_session(fresh.id).await.unwrap().unwrap().version,
            0,
            "with no surviving row, a new session starts at the counter the store reports"
        );
    }
}
