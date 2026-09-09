//! Compatibility facade for package-owned internal API workflows.

use super::*;
use control_api::internal::{
    EffectFuture, InternalEffectError, InternalEffects, InternalState, VerifyIdTokenCommand,
};
use control_persistence::api_internal::InternalPersistence;

pub(super) fn application_state(state: &AppState) -> InternalState {
    InternalState::new(
        InternalPersistence::new(
            control_persistence::Store::from_existing_pool(state.store.pool().clone()),
            state.tenant_store.clone(),
        ),
        state.tenant_domain.clone(),
        Arc::new(control_api::trace_context::current_trace_context),
    )
}

pub(super) struct RootInternalEffects(pub(super) Arc<AppState>);

pub(super) fn effects(state: Arc<AppState>) -> Arc<dyn InternalEffects> {
    Arc::new(RootInternalEffects(state))
}

impl InternalEffects for RootInternalEffects {
    fn verify_id_token<'a>(
        &'a self,
        command: &'a VerifyIdTokenCommand,
    ) -> EffectFuture<'a, String> {
        Box::pin(async move {
            self.0
                .auth
                .verify_id_token(
                    command.id_token(),
                    command.access_token(),
                    command.nonce(),
                    command.audience(),
                )
                .await
                .map(|identity| identity.subject)
                .map_err(|error| match error {
                    control_api::authentication::AuthenticationError::Unauthenticated => {
                        InternalEffectError::Unauthorized
                    }
                    control_api::authentication::AuthenticationError::MetadataUnavailable
                    | control_api::authentication::AuthenticationError::InvalidClient
                    | control_api::authentication::AuthenticationError::Persistence => {
                        InternalEffectError::Unavailable
                    }
                })
        })
    }

    fn product_lookup<'a>(&'a self, provider: &'a str, gtin14: &'a str) -> EffectFuture<'a, Value> {
        Box::pin(async move {
            self.0
                .transport
                .extraction_broker
                .product_lookup(provider, gtin14)
                .await
                .map_err(|_| InternalEffectError::Unavailable)
        })
    }
}
