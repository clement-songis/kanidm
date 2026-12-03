use crate::https::ServerState;
use axum::{
    routing::{get, post},
    Router,
};
use axum_htmx::HxRequestGuardLayer;

pub(crate) mod accounts;
pub(crate) mod common;
pub(crate) mod groups;
pub(crate) mod oauth2;
pub(crate) mod persons;

pub fn admin_router() -> Router<ServerState> {
    let unguarded_router = Router::new()
        .route("/persons", get(persons::view_persons_get))
        .route(
            "/person/{person_uuid}/view",
            get(persons::view_person_view_get),
        )
        .route("/groups", get(groups::view_groups_get))
        .route("/group/{group_uuid}/view", get(groups::view_group_view_get))
        .route("/oauth2", get(oauth2::view_oauth2_get));
    let guarded_router = Router::new().layer(HxRequestGuardLayer::new("/ui"));

    Router::new().merge(unguarded_router).merge(guarded_router)
}

pub fn admin_api_router() -> Router<ServerState> {
    let unguarded_router = Router::new()
        .route("/person/create", post(persons::create_person))
        .route("/person/{person_uuid}/remove", post(persons::remove_person))
        .route(
            "/person/{person_uuid}/attrs/{section}",
            post(persons::save_person_attrs),
        )
        .route(
            "/person/{person_uuid}/reset_token",
            post(persons::create_reset_token),
        )
        .route(
            "/person/{person_uuid}/reset_token/send",
            post(persons::send_reset_token),
        )
        .route(
            "/person/{person_uuid}/softlock_reset",
            post(persons::reset_softlock),
        )
        .route(
            "/account/{kind}/{uuid}/posix_enable",
            post(accounts::posix_enable),
        )
        .route(
            "/account/{kind}/{uuid}/ssh_key/add",
            post(accounts::ssh_key_add),
        )
        .route(
            "/account/{kind}/{uuid}/ssh_key/remove",
            post(accounts::ssh_key_remove),
        )
        .route(
            "/account/{kind}/{uuid}/session/{session_id}/destroy",
            post(accounts::session_destroy),
        )
        .route("/group/create", post(groups::create_group))
        .route(
            "/group/{group_uuid}/attrs/{section}",
            post(groups::save_group_attrs),
        )
        .route(
            "/group/{group_uuid}/posix_enable",
            post(groups::enable_group_posix),
        )
        .route(
            "/group/{group_uuid}/policy_enable",
            post(groups::enable_group_policy),
        )
        .route("/group/{group_uuid}/remove", post(groups::remove_group))
        .route("/group/{group_uuid}/add_member", post(groups::add_member))
        .route(
            "/group/{group_uuid}/remove_member",
            post(groups::remove_member),
        );

    let guarded_router = Router::new().layer(HxRequestGuardLayer::new("/ui"));

    Router::new().merge(unguarded_router).merge(guarded_router)
}
