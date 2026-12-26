//! Users as principals: what lets a guard, a token and a sign-in surface
//! treat a front-end user as they treat any other caller.
//!
//! The kind is `user`. A user holds no panel permissions; what a user may do
//! is the application's to decide from who they are.

use std::sync::Arc;

use laterite_auth::password::verify_password;
use laterite_auth::principal::{
    Credential, Principal, PrincipalRef, PrincipalStore, PrincipalStoreReg,
};
use laterite_auth::{AuthError, PermissionSet, RequestContext};
use laterite_core::strata::async_trait;
use laterite_core::Db;

use crate::model::{LoginAttribute, User};
use crate::settings::UserSettings;
use crate::store;

/// The kind a user's [`PrincipalRef`] carries.
pub const KIND: &str = "user";

/// The store of users, as principals.
pub struct UserStore;

/// The store as a module registers it.
pub fn store_reg() -> PrincipalStoreReg {
    PrincipalStoreReg::new(Arc::new(UserStore))
}

fn principal(user: &User) -> Principal {
    Principal::new(
        PrincipalRef::new(KIND, user.id),
        user.display_name.clone(),
        PermissionSet::default(),
    )
    .active(user.is_active())
}

fn failed(error: impl std::fmt::Display) -> AuthError {
    AuthError::Data(error.to_string())
}

#[async_trait]
impl PrincipalStore for UserStore {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn find(&self, db: &Db, id: i64) -> Result<Option<Principal>, AuthError> {
        Ok(store::find_user(db, id)
            .await
            .map_err(failed)?
            .as_ref()
            .map(principal))
    }

    /// The user whose login and password these are. A wrong login, a wrong
    /// password, a banned user and one not yet activated are all the same
    /// answer, so asking tells nobody which accounts exist.
    async fn by_credential(
        &self,
        db: &Db,
        credential: Credential<'_>,
        _ctx: &RequestContext,
    ) -> Result<Principal, AuthError> {
        let Credential::Password { login, password } = credential else {
            return Err(AuthError::InvalidCredentials);
        };
        let attribute = UserSettings::load(db).await.login_attribute;
        let user = store::find_user_by(db, attribute, login.trim())
            .await
            .map_err(failed)?
            .ok_or(AuthError::InvalidCredentials)?;
        let hash = user
            .password_hash
            .as_deref()
            .ok_or(AuthError::InvalidCredentials)?;
        if !verify_password(password, hash).map_err(failed)? || !user.is_active() {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(principal(&user))
    }

    async fn by_email(&self, db: &Db, email: &str) -> Result<Option<Principal>, AuthError> {
        Ok(store::find_user_by(db, LoginAttribute::Email, email.trim())
            .await
            .map_err(failed)?
            .as_ref()
            .map(principal))
    }

    async fn has_credential(&self, db: &Db, id: i64) -> Result<bool, AuthError> {
        Ok(store::find_user(db, id)
            .await
            .map_err(failed)?
            .is_some_and(|user| user.password_hash.is_some()))
    }
}
