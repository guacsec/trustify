//! The console's help menu and its about modal.

use crate::{api, correlation::timestamp, model::WellKnownInfo};
use build_info::BuildInfo;
use patternfly_yew::prelude::*;
use time::OffsetDateTime;
use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;
use yew_oauth2::prelude::*;

const PRODUCT_NAME: &str = "Trustify";
const DOCUMENTATION_URL: &str = "https://trustification.io/";
/// The logo, relative to the document base so it works under `/console/` too.
const LOGO: &str = "branding/logo.svg";

build_info::build_info!(fn frontend_build);

/// Help actions in the navbar.
#[function_component(HelpMenu)]
pub fn help_menu() -> Html {
    let backdrop = use_backdrop();

    let onabout = use_callback(backdrop, |_, backdrop| {
        if let Some(backdrop) = backdrop {
            backdrop.open(html! { <About /> });
        }
    });

    html! {
        <Dropdown
            variant={MenuToggleVariant::Plain}
            icon={Icon::QuestionCircle}
            aria_label="Help menu"
            position={Position::Right}
            full_height=true
        >
            <MenuAction onclick={onabout}>{ "About" }</MenuAction>
        </Dropdown>
    }
}

/// The backend's information, refreshed with the session's token.
#[derive(Clone, PartialEq)]
enum Backend {
    Loading,
    Ready(WellKnownInfo),
    Failed(String),
}

#[function_component(About)]
fn about() -> Html {
    let discovered = use_context::<WellKnownInfo>().map(|info| AttrValue::from(info.version));
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|token| token.access_token());
    let backend = use_state_eq(|| Backend::Loading);

    // Discovery ran before login, the backend only includes its build for a valid token.
    {
        let backend = backend.clone();
        use_effect_with(token, move |token| {
            let token = token.clone();
            spawn_local(async move {
                backend.set(match api::fetch_well_known(token.as_deref()).await {
                    Ok(info) => Backend::Ready(info),
                    Err(err) => Backend::Failed(err.to_string()),
                });
            });
        });
    }

    let backend = match &*backend {
        Backend::Loading => html! {
            <BuildDetails title="Backend" version={discovered} loading=true />
        },
        Backend::Ready(info) => html! {
            <BuildDetails
                title="Backend"
                version={AttrValue::from(info.version.clone())}
                build={info.build.clone()}
            />
        },
        Backend::Failed(err) => html! {
            <>
                <BuildDetails title="Backend" version={discovered} />
                <Alert
                    title="Failed to load the backend's build information"
                    r#type={AlertType::Warning}
                    inline=true
                    plain=true
                >
                    <p>{ err.clone() }</p>
                </Alert>
            </>
        },
    };

    let frontend = frontend_build();
    let year = js_sys::Date::new_0().get_full_year();
    html! {
        <Bullseye plain=true>
            <AboutModal
                brand_image_src={LOGO}
                brand_image_alt="Logo"
                product_name={PRODUCT_NAME}
                trademark={format!("COPYRIGHT © 2020, {year}")}
                has_no_content_container=true
            >
                <Content>
                    <p>
                        { PRODUCT_NAME }
                        { " is a proactive service that assists in risk management of Open Source Software (OSS) packages and dependencies. " }
                        { PRODUCT_NAME }
                        { " brings awareness to and remediation of OSS vulnerabilities discovered within the software supply chain." }
                    </p>
                    <p>
                        { "For more information refer to " }
                        <a href={DOCUMENTATION_URL} target="_blank">{ format!("{PRODUCT_NAME} documentation") }</a>
                    </p>
                </Content>
                <br />
                <Grid gutter=true>
                    <GridItem cols={[12.all(), 6.md()]}>
                        { backend }
                    </GridItem>
                    <GridItem cols={[12.all(), 6.md()]}>
                        <BuildDetails
                            title="Frontend"
                            version={AttrValue::from(frontend.crate_info.version.to_string())}
                            build={Box::new(frontend.clone())}
                        />
                    </GridItem>
                </Grid>
            </AboutModal>
        </Bullseye>
    }
}

#[derive(Clone, PartialEq, Properties)]
struct BuildDetailsProps {
    title: AttrValue,
    /// The version, if known.
    #[prop_or_default]
    version: Option<AttrValue>,
    /// The build, if the side reported it.
    #[prop_or_default]
    build: Option<Box<BuildInfo>>,
    /// The build is still loading.
    #[prop_or_default]
    loading: bool,
}

/// The version and build of one side, backend or frontend.
#[function_component(BuildDetails)]
fn build_details(props: &BuildDetailsProps) -> Html {
    let value = |content: Option<Html>| -> Html {
        match content {
            Some(content) => content,
            None if props.loading => html! {
                <Skeleton font_size={SkeletonFontSize::Sm} width="8rem" screenreader_text="Loading" />
            },
            None => html! { "Not available" },
        }
    };

    let build = props.build.as_deref();
    let git = build.and_then(|build| build.version_control.as_ref()?.git());

    let commit = git.map(|git| {
        let (label, color) = match git.dirty {
            true => ("dirty", Color::Orange),
            false => ("clean", Color::Green),
        };
        html! {
            <Flex space_items={[SpaceItems::Small]} modifiers={[FlexModifier::Align(Alignment::Center)]}>
                <FlexItem>
                    <Tooltip text={git.commit_id.clone()}>
                        <span>{ &git.commit_short_id }</span>
                    </Tooltip>
                </FlexItem>
                <FlexItem>
                    <Label {label} {color} compact=true />
                </FlexItem>
            </Flex>
        }
    });
    let branch = git
        .and_then(|git| git.branch.clone())
        .map(|branch| html! { branch });
    let built = build
        .and_then(|build| OffsetDateTime::from_unix_timestamp(build.timestamp.timestamp()).ok())
        .map(|built| timestamp(&built));
    let features = build.map(|build| match build.crate_info.enabled_features.as_slice() {
        [] => html! { "None" },
        features => html! {
            <Flex space_items={[SpaceItems::Small]}>
                { for features.iter().map(|feature| html_nested! {
                    <FlexItem><Label label={feature.clone()} compact=true /></FlexItem>
                }) }
            </Flex>
        },
    });

    html! {
        <Stack gutter=true>
            <StackItem><Title level={Level::H3} size={Size::Large}>{ props.title.clone() }</Title></StackItem>
            <StackItem><DescriptionList mode={[DescriptionListMode::Horizontal]} compact=true>
                <DescriptionGroup term="Version">
                    { value(props.version.clone().map(|version| html! { version })) }
                </DescriptionGroup>
                <DescriptionGroup term="Commit">{ value(commit) }</DescriptionGroup>
                <DescriptionGroup term="Branch">{ value(branch) }</DescriptionGroup>
                <DescriptionGroup term="Built">{ value(built) }</DescriptionGroup>
                <DescriptionGroup term="Features">{ value(features) }</DescriptionGroup>
            </DescriptionList></StackItem>
        </Stack>
    }
}
