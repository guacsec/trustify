//! Session recovery and the console's user menu.

use gloo_net::http::Request;
use patternfly_yew::prelude::*;
use serde::Deserialize;
use std::cell::RefCell;
use trustify_api::FrontendOidcInfo;
use url::Url;
use wasm_bindgen_futures::spawn_local;
use web_sys::AbortSignal;
use yew::prelude::*;
use yew_oauth2::{openid, prelude::*};

use crate::AppRoute;

const LOGGED_OUT: &str = "trustify.auth.logged-out";

thread_local! {
    static AUTHENTICATION_FAILED: RefCell<Option<Callback<String>>> = const { RefCell::new(None) };
}

/// Notify the session that a request's bearer token was rejected.
pub fn authentication_failed(token: Option<&str>) {
    if let Some(token) = token {
        let callback = AUTHENTICATION_FAILED.with_borrow(Clone::clone);
        if let Some(callback) = callback {
            callback.emit(token.to_owned());
        }
    }
}

fn is_logged_out() -> bool {
    gloo_utils::window()
        .session_storage()
        .ok()
        .flatten()
        .and_then(|storage| storage.get_item(LOGGED_OUT).ok().flatten())
        .is_some()
}

fn remember_logout(logged_out: bool) {
    let Some(storage) = gloo_utils::window().session_storage().ok().flatten() else {
        return;
    };
    let result = if logged_out {
        storage.set_item(LOGGED_OUT, "true")
    } else {
        storage.remove_item(LOGGED_OUT)
    };
    if let Err(err) = result {
        tracing::debug!("Failed to remember logout: {err:?}");
    }
}

#[derive(Clone, PartialEq)]
struct SessionActions {
    logout: Callback<()>,
}

#[derive(Clone, Copy)]
enum SessionEnd {
    Logout,
    RejectedToken,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionStatus {
    Active,
    SigningOut,
    LoggedOut,
}

#[derive(Deserialize)]
struct ProviderMetadata {
    issuer: Url,
    authorization_endpoint: Url,
}

/// Cognito's managed login domain serves both authorization and sign-out.
async fn cognito_logout_url(oidc: &FrontendOidcInfo, mount_url: &Url) -> Option<Url> {
    let issuer = Url::parse(&oidc.issuer_url).ok()?;
    let cognito_issuer = issuer.domain().is_some_and(|host| {
        (host.starts_with("cognito-idp.") || host.starts_with("issuer-cognito-idp."))
            && (host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn"))
    });
    let discovery = format!(
        "{}/.well-known/openid-configuration",
        issuer.as_str().trim_end_matches('/')
    );
    let signal = AbortSignal::timeout_with_u32(5000);
    let response = Request::get(&discovery)
        .abort_signal(Some(&signal))
        .send()
        .await;
    let metadata = match response {
        Ok(response) if response.ok() => response.json::<ProviderMetadata>().await.ok(),
        _ => None,
    };
    if let Some(metadata) = metadata.filter(|metadata| metadata.issuer == issuer) {
        let endpoint = metadata.authorization_endpoint;
        let cognito_domain = endpoint.domain().is_some_and(|host| {
            host.ends_with(".amazoncognito.com") || host.ends_with(".amazoncognito.com.cn")
        });
        if (cognito_issuer || cognito_domain) && endpoint.scheme() == "https" {
            let mut logout = endpoint.join("/logout").ok()?;
            logout
                .query_pairs_mut()
                .append_pair("client_id", &oidc.client_id)
                .append_pair("logout_uri", mount_url.as_str());
            return Some(logout);
        }
    }

    if cognito_issuer {
        tracing::warn!("Failed to discover the Cognito logout URL");
        return Some(mount_url.clone());
    }
    None
}

/// Content protected by the authenticated console session.
#[derive(PartialEq, Properties)]
pub struct SessionProps {
    /// The console shown while authenticated.
    pub children: Html,
    /// The console mount to return to after sign-out.
    pub mount_url: Url,
    /// The frontend OIDC configuration.
    pub oidc: FrontendOidcInfo,
}

/// End rejected sessions and offer an explicit login after logout, including after an IdP redirect.
#[function_component(Session)]
pub fn session(props: &SessionProps) -> Html {
    let agent = openid::use_auth_agent();
    let latest_token = use_latest_access_token();
    let status = use_state_eq(|| {
        if is_logged_out() {
            SessionStatus::LoggedOut
        } else {
            SessionStatus::Active
        }
    });
    let signing_out = use_mut_ref(|| false);

    let end_session = use_callback(
        (
            agent.clone(),
            status.clone(),
            signing_out.clone(),
            props.mount_url.clone(),
            props.oidc.clone(),
        ),
        |reason, (agent, status, signing_out, mount_url, oidc)| {
            if signing_out.replace(true) {
                return;
            }
            remember_logout(true);
            match reason {
                SessionEnd::Logout => {
                    status.set(SessionStatus::SigningOut);
                    let (agent, status, mount_url, oidc) = (
                        agent.clone(),
                        status.clone(),
                        mount_url.clone(),
                        oidc.clone(),
                    );
                    spawn_local(async move {
                        if let Some(url) = cognito_logout_url(&oidc, &mount_url).await {
                            match gloo_utils::window().location().replace(url.as_str()) {
                                Ok(()) => return,
                                Err(err) => tracing::warn!("Failed to navigate to logout: {err:?}"),
                            }
                        } else if let Some(agent) = agent
                            && let Err(err) = agent.logout()
                        {
                            tracing::warn!("Failed to log out: {err}");
                        }
                        status.set(SessionStatus::LoggedOut);
                    });
                }
                SessionEnd::RejectedToken => {
                    status.set(SessionStatus::LoggedOut);
                    // Reload the console to discard the in-memory OIDC session.
                    if let Err(err) = gloo_utils::window().location().replace(mount_url.as_str()) {
                        tracing::warn!("Failed to reset the console session: {err:?}");
                    }
                }
            }
        },
    );

    let recover = end_session.reform(|()| SessionEnd::RejectedToken);
    use_effect_with((latest_token, recover), |(latest_token, recover)| {
        let latest_token = latest_token.clone();
        let recover = recover.clone();
        AUTHENTICATION_FAILED.with_borrow_mut(|handler| {
            *handler = Some(Callback::from(move |rejected: String| {
                // An old request must not end a session whose token was already refreshed.
                if latest_token
                    .as_ref()
                    .and_then(|token| token.access_token())
                    .as_deref()
                    == Some(rejected.as_str())
                {
                    recover.emit(());
                }
            }));
        });
        || AUTHENTICATION_FAILED.with_borrow_mut(|handler| *handler = None)
    });

    let login = use_callback(agent, move |_, agent| {
        if let Some(agent) = agent {
            if let Err(err) = agent.start_login() {
                tracing::warn!("Failed to start login: {err}");
            } else {
                remember_logout(false);
            }
        }
    });

    if *status != SessionStatus::Active {
        let pending = *status == SessionStatus::SigningOut;
        let title = if pending {
            "Logging out…"
        } else {
            "You are logged out"
        };
        return html! {
            <Bullseye>
                <EmptyState {title} icon={Icon::User}>
                    <Button variant={ButtonVariant::Primary} onclick={login} disabled={pending}>{ "Log in" }</Button>
                </EmptyState>
            </Bullseye>
        };
    }

    let logout = end_session.reform(|()| SessionEnd::Logout);
    html! {
        <ContextProvider<SessionActions> context={SessionActions { logout }}>
            <openid::RouterRedirect<AppRoute> logout={AppRoute::SbomList}>
                {props.children.clone()}
            </openid::RouterRedirect<AppRoute>>
        </ContextProvider<SessionActions>>
    }
}

/// The user menu item in the navbar, shown only for an authenticated session.
#[function_component(UserMenu)]
pub fn user_menu() -> Html {
    let actions = use_context::<SessionActions>();
    let auth = use_auth_state();
    let Some(actions) = actions.filter(|_| {
        auth.as_ref()
            .and_then(OAuth2Context::authentication)
            .is_some()
    }) else {
        return Html::default();
    };

    html! {
        <ToolbarItem>
            <Dropdown text={html! { "User" }} icon={html! { {Icon::User} }} aria_label="User menu" position={Position::Right} full_height=true>
                <MenuAction onclick={actions.logout}>{ "Log out" }</MenuAction>
            </Dropdown>
        </ToolbarItem>
    }
}
