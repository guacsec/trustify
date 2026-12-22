mod about;
mod advisory;
mod advisory_list;
mod api;
mod auth;
mod confidence;
mod confirm;
mod correlation;
mod freshness;
mod importer;
mod ingest;
mod ingest_drop;
mod model;
mod number;
mod options;
mod organization;
mod provider_alias;
mod query;
mod resolution;
mod sbom_list;
mod score;
mod sort;
mod stored;
mod tools;

use about::HelpMenu;
use advisory::AdvisoryPage;
use advisory_list::AdvisoryList;
use auth::{Session, UserMenu};
use browser_panic_hook::{CustomBody, IntoPanicHook};
use correlation::CorrelationView;
use ingest::IngestPage;
use ingest_drop::{IngestDropZone, IngestionProvider};
use model::WellKnownInfo;
use options::OptionsPage;
use patternfly_yew::prelude::*;
use query::QueryPage;
use sbom_list::SbomList;
use tools::{Tool, ToolRoute};
use url::Url;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;
use yew::{Renderer, prelude::*, set_custom_panic_hook};
use yew_nested_router::{
    Target,
    prelude::{Switch as RouterSwitch, *},
};
use yew_oauth2::{openid, prelude::*};

#[derive(Debug, Default, Clone, PartialEq, Eq, Target)]
pub enum AppRoute {
    #[default]
    #[target(index)]
    SbomList,
    Correlation {
        id: String,
    },
    AdvisoryList,
    Advisory {
        id: String,
    },
    Organizations,
    Organization {
        id: String,
    },
    Query,
    Tools(ToolRoute),
    Ingest,
    Options,
    CorrelationStatus,
    ProviderAliases,
    Confidence,
    Importers,
    Importer {
        name: String,
    },
}

impl AppRoute {
    fn requires_correlation(&self) -> bool {
        matches!(
            self,
            Self::Correlation { .. }
                | Self::Query
                | Self::Options
                | Self::CorrelationStatus
                | Self::ProviderAliases
                | Self::Confidence
        )
    }
}

pub fn main() -> Result<(), JsValue> {
    let log_level = if cfg!(debug_assertions) {
        log::Level::Trace
    } else {
        log::Level::Info
    };
    wasm_logger::init(wasm_logger::Config::new(log_level));
    set_custom_panic_hook(
        CustomBody(Box::new(|details| {
            format!(
                r#"
<div class="pf-v6-l-bullseye">
  <div class="pf-v6-l-bullseye__item">
    <div class="pf-v6-c-alert pf-m-danger" aria-label="Application panicked">
      <div class="pf-v6-c-alert__icon">
        <i class="fas fa-fw fa-exclamation-circle" aria-hidden="true"></i>
      </div>
      <p class="pf-v6-c-alert__title">Application panicked</p>
      <div class="pf-v6-c-alert__description">
        <pre>{message}</pre>
      </div>
    </div>
  </div>
</div>
"#,
                message = details.message()
            )
        }))
        .into_panic_hook(),
    );
    Renderer::<Application>::new().render();
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
enum DiscoveryState {
    Loading,
    Ready(WellKnownInfo),
    Failed(String),
}

#[function_component(Application)]
fn app() -> Html {
    let state = use_state(|| DiscoveryState::Loading);

    {
        let state = state.clone();
        use_effect_with((), move |()| {
            spawn_local(async move {
                match api::fetch_well_known(None).await {
                    Ok(info) => state.set(DiscoveryState::Ready(info)),
                    Err(e) => state.set(DiscoveryState::Failed(e.to_string())),
                }
            });
        });
    }

    match &*state {
        DiscoveryState::Loading => html! {
            <Bullseye>
                <Spinner />
            </Bullseye>
        },
        DiscoveryState::Failed(err) => html! {
            <Bullseye>
                <Alert title="Failed to connect" r#type={AlertType::Danger} inline=true>
                    <p>{ err.clone() }</p>
                </Alert>
            </Bullseye>
        },
        DiscoveryState::Ready(info) => {
            let content = if let Some(oidc) = &info.frontend.oidc {
                let config = openid::Config::new(&oidc.client_id, &oidc.issuer_url);
                let scopes = oidc
                    .scope
                    .split_whitespace()
                    .map(String::from)
                    .collect::<Vec<_>>();
                let redirect_url = match redirect_url() {
                    Ok(url) => url,
                    Err(err) => {
                        return html! {
                            <Bullseye>
                                <Alert title="Failed to configure login" r#type={AlertType::Danger} inline=true>
                                    <p>{ err }</p>
                                </Alert>
                            </Bullseye>
                        };
                    }
                };
                let login_options = LoginOptions::new()
                    .with_redirect_url(redirect_url.clone())
                    .with_nested_router_redirect();
                let config = config.with_after_logout_url(redirect_url.as_str());
                let config = if let Some(url) = &oidc.end_session_url {
                    config.with_end_session_url(url)
                } else {
                    config
                };
                let config = if let Some(name) = &oidc.post_logout_redirect_name {
                    config.with_post_logout_redirect_name(name)
                } else {
                    config
                };
                html! {
                    <Router<AppRoute> default={AppRoute::SbomList}>
                        <openid::OAuth2 {config} {scopes} login_options={login_options}>
                            <Failure>
                                <AuthError />
                            </Failure>
                            <Session mount_url={redirect_url}>
                                <AppShell />
                            </Session>
                        </openid::OAuth2>
                    </Router<AppRoute>>
                }
            } else {
                html! {
                    <Router<AppRoute> default={AppRoute::SbomList}>
                        <AppShell />
                    </Router<AppRoute>>
                }
            };
            html! {
                <ContextProvider<WellKnownInfo> context={info.clone()}>
                    {content}
                </ContextProvider<WellKnownInfo>>
            }
        }
    }
}

/// Return to this UI's mount after login, including when served under `/console/`.
fn redirect_url() -> Result<Url, String> {
    let base = gloo_utils::document()
        .base_uri()
        .map_err(|err| format!("failed to get document base: {err:?}"))?
        .ok_or_else(|| "document has no base URL".to_string())?;
    Url::parse(&base).map_err(|err| format!("invalid redirect URL '{base}': {err}"))
}

#[function_component(AuthError)]
fn auth_error() -> Html {
    html! {
        <Bullseye>
            <Alert title="Authentication failed" r#type={AlertType::Danger} inline=true>
                <FailureMessage />
            </Alert>
        </Bullseye>
    }
}

#[function_component(AppShell)]
fn app_shell() -> Html {
    let correlation_enabled = use_correlation_enabled();
    html! {
        <BackdropViewer>
            <IngestionProvider>
                <RouterSwitch<AppRoute> render={move |target| switch_route(target, correlation_enabled)} />
            </IngestionProvider>
        </BackdropViewer>
    }
}

/// Read the instance capability before mounting components that call correlation APIs.
#[hook]
fn use_correlation_enabled() -> bool {
    use_context::<WellKnownInfo>().is_some_and(|info| info.correlation_enabled())
}

fn switch_route(target: AppRoute, correlation_enabled: bool) -> Html {
    if !correlation_enabled && target.requires_correlation() {
        return html! {
            <AppPage>
                <PageSection>
                    <EmptyState title="Correlation is disabled on this instance" icon={Icon::InfoCircle} />
                </PageSection>
            </AppPage>
        };
    }
    match target {
        AppRoute::Tools(route) => html! { <AppPage><tools::ToolPage {route} /></AppPage> },
        AppRoute::CorrelationStatus => html! { <AppPage><freshness::FreshnessPage /></AppPage> },
        AppRoute::Confidence => html! { <AppPage><confidence::ConfidencePage /></AppPage> },
        AppRoute::SbomList => html! {
            <AppPage>
                <SbomList />
            </AppPage>
        },
        AppRoute::Correlation { id } => html! {
            <AppPage>
                <CorrelationView sbom_id={id} />
            </AppPage>
        },
        AppRoute::AdvisoryList => html! {
            <AppPage>
                <AdvisoryList />
            </AppPage>
        },
        AppRoute::Advisory { id } => html! {
            <AppPage>
                <AdvisoryPage advisory_id={id} />
            </AppPage>
        },
        AppRoute::Organizations => html! { <AppPage><organization::OrganizationList /></AppPage> },
        AppRoute::Organization { id } => html! {
            <AppPage><organization::OrganizationPage key={id.clone()} id={id.clone()} /></AppPage>
        },
        AppRoute::Query => html! {
            <AppPage>
                <QueryPage />
            </AppPage>
        },
        AppRoute::Ingest => html! {
            <AppPage>
                <IngestPage />
            </AppPage>
        },
        AppRoute::ProviderAliases => html! {
            <AppPage>
                <provider_alias::ProviderAliasPage />
            </AppPage>
        },
        AppRoute::Options => html! {
            <AppPage>
                <OptionsPage />
            </AppPage>
        },
        AppRoute::Importers => html! {
            <AppPage>
                <importer::ImporterListPage />
            </AppPage>
        },
        AppRoute::Importer { name } => html! {
            <AppPage>
                <importer::ImporterPage {name} />
            </AppPage>
        },
    }
}

#[derive(Clone, Debug, PartialEq, Properties)]
struct PageProps {
    pub children: Children,
}

#[function_component(AppPage)]
fn page(props: &PageProps) -> Html {
    let correlation_enabled = use_correlation_enabled();
    let sidebar = html_nested! {
        <PageSidebar>
            <div class="trustify-sidebar-content">
                <Nav>
                    <NavList>
                        <NavRouterItem<AppRoute> to={AppRoute::SbomList}>
                            { "SBOMs" }
                        </NavRouterItem<AppRoute>>
                        <NavRouterItem<AppRoute> to={AppRoute::AdvisoryList}>
                            { "Advisories" }
                        </NavRouterItem<AppRoute>>
                        <NavRouterItem<AppRoute> to={AppRoute::Organizations} predicate={Callback::from(|route| matches!(route, AppRoute::Organizations | AppRoute::Organization { .. }))}>
                            { "Organizations" }
                        </NavRouterItem<AppRoute>>
                        <NavRouterItem<AppRoute> to={AppRoute::Ingest}>
                            { "Ingest" }
                        </NavRouterItem<AppRoute>>
                        <NavExpandable title="Tools">
                            <NavRouterItem<AppRoute> to={AppRoute::Tools(ToolRoute::empty(Tool::Cvss))} predicate={ToolRoute::is_active(Tool::Cvss)}>{ "CVSS" }</NavRouterItem<AppRoute>>
                            <NavRouterItem<AppRoute> to={AppRoute::Tools(ToolRoute::empty(Tool::Purl))} predicate={ToolRoute::is_active(Tool::Purl)}>{ "Package URL" }</NavRouterItem<AppRoute>>
                            <NavRouterItem<AppRoute> to={AppRoute::Tools(ToolRoute::empty(Tool::Cpe))} predicate={ToolRoute::is_active(Tool::Cpe)}>{ "CPE" }</NavRouterItem<AppRoute>>
                            if correlation_enabled {
                                <NavRouterItem<AppRoute> to={AppRoute::Query}>
                                    { "Query" }
                                </NavRouterItem<AppRoute>>
                            }
                        </NavExpandable>
                        <NavExpandable title="Administration">
                            <NavRouterItem<AppRoute> to={AppRoute::Importers}>
                                { "Importers" }
                            </NavRouterItem<AppRoute>>
                            if correlation_enabled {
                                <NavRouterItem<AppRoute> to={AppRoute::CorrelationStatus}>
                                    { "Correlation status" }
                                </NavRouterItem<AppRoute>>
                                <NavRouterItem<AppRoute> to={AppRoute::ProviderAliases}>
                                    { "Provider aliases" }
                                </NavRouterItem<AppRoute>>
                                <NavRouterItem<AppRoute> to={AppRoute::Options}>
                                    { "Options" }
                                </NavRouterItem<AppRoute>>
                            }
                        </NavExpandable>
                        <NavExpandable title="Documentation">
                            if correlation_enabled {
                                <NavRouterItem<AppRoute> to={AppRoute::Confidence}>
                                    { "Match confidence" }
                                </NavRouterItem<AppRoute>>
                            }
                            <NavLink href="/swagger-ui/" target="_blank">
                                { "API documentation" }
                                <i class="fas fa-external-link-alt pf-v6-u-ml-sm" aria-hidden="true" />
                                <span class="pf-v6-screen-reader">{ "(opens in a new tab)" }</span>
                            </NavLink>
                        </NavExpandable>
                    </NavList>
                </Nav>
                <IngestDropZone />
            </div>
        </PageSidebar>
    };

    let brand = html! {
        <MastheadBrand>
            <Title level={Level::H4}>
                { "Trustify Console" }
            </Title>
        </MastheadBrand>
    };

    let tools = html! {
        <Toolbar full_height=true>
            <ToolbarContent>
                <ToolbarGroup modifiers={[ToolbarElementModifier::End]}>
                    <ToolbarItem>
                        <HelpMenu />
                    </ToolbarItem>
                    <UserMenu />
                </ToolbarGroup>
            </ToolbarContent>
        </Toolbar>
    };

    html! {
        <Page {brand} {sidebar} {tools}>
            { for props.children.iter() }
        </Page>
    }
}
