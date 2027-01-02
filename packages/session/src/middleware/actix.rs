use std::{rc::Rc, sync::Arc};

use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    error::ErrorUnauthorized,
    http::header,
    Error, FromRequest, HttpMessage, HttpRequest,
};
use futures_util::future::{err, ok, LocalBoxFuture, Ready};

use crate::{
    middleware::{bearer_token, classify_verify_error, VerifyRejection},
    TokenClaims, TokenManager,
};

/// Actix middleware that validates JWT on every request.
///
/// # Usage
/// ```ignore
/// App::new()
///     .app_data(web::Data::new(manager))
///     .wrap(JwtMiddleware::default())
/// ```
#[derive(Default)]
pub struct JwtMiddleware {
    _private: (),
}

impl<S, B> Transform<S, ServiceRequest> for JwtMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = JwtMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(JwtMiddlewareService {
            service: Rc::new(service),
        })
    }
}

pub struct JwtMiddlewareService<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for JwtMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        if let Err(rejection) = authenticate_service_request(&req) {
            return Box::pin(async move { Err(rejection) });
        }

        let svc = self.service.clone();
        Box::pin(async move { svc.call(req).await })
    }
}

fn authenticate_service_request(req: &ServiceRequest) -> Result<(), Error> {
    let Some(manager) = req
        .app_data::<actix_web::web::Data<Arc<TokenManager>>>()
        .map(|d| d.get_ref().clone())
    else {
        return Ok(());
    };

    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(bearer_token)
    {
        let claims = manager
            .verify(auth)
            .map_err(|e| match classify_verify_error(&e) {
                VerifyRejection::Expired => ErrorUnauthorized("token expired"),
                VerifyRejection::Invalid => ErrorUnauthorized("invalid token"),
            })?;
        req.extensions_mut().insert(claims);
    }
    Ok(())
}

impl FromRequest for TokenClaims {
    type Error = Error;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _: &mut actix_web::dev::Payload) -> Self::Future {
        match req.extensions().get::<TokenClaims>() {
            Some(claims) => ok(claims.clone()),
            // Audit R1-SESS-1: fail closed. A request that reached the
            // handler without verified claims is unauthenticated — handing
            // the handler an all-empty claims value silently made every
            // consumer of this extractor an anonymous identity (empty
            // `sub`, `exp` 0) instead of a 401.
            None => err(ErrorUnauthorized("authentication required")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use actix_web::{http::StatusCode, test::TestRequest, web::Data, FromRequest, HttpResponse};
    use uuid::Uuid;

    use super::*;
    use crate::{SessionConfig, TokenClaims, TokenManager, TokenType};

    fn test_manager() -> Arc<TokenManager> {
        Arc::new(TokenManager::new(SessionConfig::new(
            "test-secret-that-is-at-least-32-bytes-long",
        )))
    }

    fn sign_access(manager: &TokenManager, username: &str) -> String {
        let claims = TokenClaims::new(
            Uuid::now_v7(),
            username.to_owned(),
            TokenType::Access,
            300,
            "kirino",
        );
        manager.sign(&claims).expect("sign access token")
    }

    fn sign_expired(manager: &TokenManager, username: &str) -> String {
        let claims = TokenClaims {
            sub: Uuid::now_v7().to_string(),
            username: username.to_owned(),
            token_type: TokenType::Access,
            iat: 1_000,
            exp: 1_001,
            iss: "kirino".to_owned(),
            jti: Uuid::now_v7().to_string(),
            sid: None,
            roles: Vec::new(),
            user_id: None,
            tenant_id: None,
            relay_id: None,
            workspace_id: None,
            aud: None,
            permissions: Vec::new(),
            amr: Vec::new(),
            client_id: None,
        };
        manager.sign(&claims).expect("sign expired token")
    }

    #[test]
    fn service_request_inserts_claims_for_valid_bearer() {
        let manager = test_manager();
        let token = sign_access(&manager, "alice");
        let req = TestRequest::default()
            .app_data(Data::new(Arc::clone(&manager)))
            .insert_header(("Authorization", format!("bEaReR {token}")))
            .to_srv_request();

        authenticate_service_request(&req).expect("valid bearer must pass");
        let extensions = req.extensions();
        let stored = extensions
            .get::<TokenClaims>()
            .expect("verified claims must be inserted into request extensions");
        assert_eq!(stored.username, "alice");
    }

    /// MUT:actix-expired-and-invalid-rejected — expired and invalid Bearer
    /// tokens return 401 and do not attach claims.
    #[test]
    fn service_request_rejects_expired_and_invalid_tokens_with_401() {
        let manager = test_manager();
        let expired = sign_expired(&manager, "alice");
        let expired_req = TestRequest::default()
            .app_data(Data::new(Arc::clone(&manager)))
            .insert_header(("Authorization", format!("Bearer {expired}")))
            .to_srv_request();
        let err =
            authenticate_service_request(&expired_req).expect_err("expired token must be rejected");
        assert_eq!(err.error_response().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(err.to_string(), "token expired");
        assert!(expired_req.extensions().get::<TokenClaims>().is_none());

        let invalid_req = TestRequest::default()
            .app_data(Data::new(Arc::clone(&manager)))
            .insert_header(("Authorization", "Bearer not-a-jwt"))
            .to_srv_request();
        let err =
            authenticate_service_request(&invalid_req).expect_err("invalid token must be rejected");
        assert_eq!(err.error_response().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(err.to_string(), "invalid token");
        assert!(invalid_req.extensions().get::<TokenClaims>().is_none());
    }

    #[test]
    fn service_request_without_manager_or_bearer_passes_through_without_claims() {
        let no_manager = TestRequest::default()
            .insert_header(("Authorization", "Bearer anything"))
            .to_srv_request();
        authenticate_service_request(&no_manager).expect("missing manager passes through");
        assert!(no_manager.extensions().get::<TokenClaims>().is_none());

        let manager = test_manager();
        let basic = TestRequest::default()
            .app_data(Data::new(Arc::clone(&manager)))
            .insert_header(("Authorization", "Basic dXNlcjpwYXNz"))
            .to_srv_request();
        authenticate_service_request(&basic).expect("non-Bearer passes through");
        assert!(basic.extensions().get::<TokenClaims>().is_none());
    }

    /// MUT:actix-extractor-fail-closed — extracting TokenClaims without
    /// verified claims in extensions fails with 401 instead of fabricating an
    /// anonymous identity.
    #[test]
    fn token_claims_extractor_fails_closed_and_succeeds_when_present() {
        let missing = TestRequest::default().to_http_request();
        let err = TokenClaims::extract(&missing)
            .into_inner()
            .expect_err("missing claims must fail closed");
        assert_eq!(err.error_response().status(), StatusCode::UNAUTHORIZED);

        let claims = TokenClaims::new(
            Uuid::now_v7(),
            "dave".to_owned(),
            TokenType::Access,
            300,
            "kirino",
        );
        let present = TestRequest::default().to_http_request();
        present.extensions_mut().insert(claims);
        let extracted = TokenClaims::extract(&present)
            .into_inner()
            .expect("inserted claims must extract");
        assert_eq!(extracted.username, "dave");
    }

    /// End-to-end check through `JwtMiddleware` itself (not only the helper).
    #[actix_web::test]
    async fn jwt_middleware_end_to_end_inserts_or_rejects() {
        use actix_web::{web, App};

        let manager = test_manager();
        let token = sign_access(&manager, "eve");
        let expired = sign_expired(&manager, "eve");

        let ok_app = actix_web::test::init_service(
            App::new()
                .app_data(Data::new(Arc::clone(&manager)))
                .wrap(JwtMiddleware::default())
                .route(
                    "/me",
                    web::get().to(|claims: TokenClaims| async move {
                        HttpResponse::Ok().body(claims.username)
                    }),
                ),
        )
        .await;

        let ok_req = TestRequest::get()
            .uri("/me")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let ok_resp = actix_web::test::call_service(&ok_app, ok_req).await;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(actix_web::test::read_body(ok_resp).await, "eve");

        let bad_req = TestRequest::get()
            .uri("/me")
            .insert_header(("Authorization", format!("Bearer {expired}")))
            .to_request();
        let bad_err = actix_web::test::try_call_service(&ok_app, bad_req)
            .await
            .expect_err("expired token must fail middleware");
        assert_eq!(bad_err.error_response().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(bad_err.to_string(), "token expired");

        // Without a Bearer header the middleware passes through, and the
        // handler's TokenClaims extractor still fails closed with 401.
        let no_hdr_req = TestRequest::get().uri("/me").to_request();
        let no_hdr_resp = actix_web::test::call_service(&ok_app, no_hdr_req).await;
        assert_eq!(no_hdr_resp.status(), StatusCode::UNAUTHORIZED);
    }
}
