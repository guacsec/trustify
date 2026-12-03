use crate::{
    AppRoute,
    advisory::{AdvisoryFormat, advisory_link},
    advisory_list::date,
    api::{self, ApiError},
    stored::{use_stored_pagination, use_stored_text},
};
use patternfly_yew::prelude::*;
use std::{cell::Cell as CancelFlag, rc::Rc};
use trustify_client::api::types::{AdvisoryHead, OrganizationSummary};
use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;
use yew_nested_router::components::Link;
use yew_oauth2::prelude::use_latest_access_token;

const MISSING: &str = "—";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Column {
    Name,
    CpeKey,
    Website,
}

#[derive(Clone, PartialEq)]
struct OrganizationEntry(OrganizationSummary);

impl TableEntryRenderer<Column> for OrganizationEntry {
    fn render_cell(&self, context: CellContext<'_, Column>) -> Cell {
        let organization = &self.0;
        match context.column {
            Column::Name => html! {
                <Link<AppRoute> to={AppRoute::Organization { id: organization.id.to_string() }}>
                    { &organization.name }
                </Link<AppRoute>>
            }
            .into(),
            Column::CpeKey => html!(organization.cpe_key.as_deref().unwrap_or(MISSING)).into(),
            Column::Website => html!(organization.website.as_deref().unwrap_or(MISSING)).into(),
        }
    }
}

#[function_component(OrganizationList)]
pub fn organization_list() -> Html {
    let page = use_state_eq(|| None::<Result<Vec<OrganizationEntry>, String>>);
    let total = use_state_eq(|| None::<usize>);
    let search = use_stored_text("organization-list", "search");
    let pagination = use_stored_pagination("organization-list", *total);
    let token = use_latest_access_token().and_then(|token| token.access_token());

    {
        let (page, total) = (page.clone(), total.clone());
        use_effect_with(
            ((*search).clone(), pagination.control, token),
            move |(query, control, token)| {
                let (query, control, token) = (query.clone(), *control, token.clone());
                let cancelled = Rc::new(CancelFlag::new(false));
                let pending = cancelled.clone();
                page.set(None);
                spawn_local(async move {
                    let response = api::fetch_organizations(
                        &query,
                        control.page * control.per_page,
                        control.per_page,
                        token.as_deref(),
                    )
                    .await;
                    if !pending.get() {
                        page.set(Some(match response {
                            Ok(response) => {
                                total.set(
                                    response.total.and_then(|total| usize::try_from(total).ok()),
                                );
                                Ok(response.items.into_iter().map(OrganizationEntry).collect())
                            }
                            Err(error) => Err(error.to_string()),
                        }));
                    }
                });
                move || cancelled.set(true)
            },
        );
    }

    let onsearch = {
        let search = search.clone();
        let navigate = pagination.onnavigation.clone();
        Callback::from(move |value: String| {
            if value != *search {
                navigate.emit(Navigation::First);
                search.set(value);
            }
        })
    };

    let items = use_memo(page.clone(), |page| {
        page.as_ref()
            .and_then(|result| result.as_ref().ok())
            .cloned()
            .unwrap_or_default()
    });
    let (entries, _) = use_table_data(MemoizedTableModel::new(items));
    let header = html_nested! {
        <TableHeader<Column>>
            <TableColumn<Column> label="Name" index={Column::Name} />
            <TableColumn<Column> label="CPE key" index={Column::CpeKey} />
            <TableColumn<Column> label="Website" index={Column::Website} />
        </TableHeader<Column>>
    };

    html! {
        <PageSection>
            <Title level={Level::H1}>{ "Organizations" }</Title>
            <Toolbar>
                <ToolbarContent>
                    <ToolbarItem>
                        <label for="organization-search" class="pf-v6-screen-reader">{ "Search organizations" }</label>
                        <TextInput id="organization-search" placeholder="Search organizations..."
                            onchange={onsearch} value={(*search).clone()} />
                    </ToolbarItem>
                    <ToolbarItem r#type={ToolbarItemType::Pagination}>
                        <SimplePagination pagination={pagination.clone()} total={*total} />
                    </ToolbarItem>
                </ToolbarContent>
            </Toolbar>
            {
                match &*page {
                    None => html!(<Bullseye><Spinner /></Bullseye>),
                    Some(Err(error)) => html! {
                        <Alert title="Failed to load organizations" r#type={AlertType::Danger} inline=true>
                            <p>{ error }</p>
                        </Alert>
                    },
                    Some(Ok(items)) if items.is_empty() => html! {
                        <EmptyState title="No organizations found" icon={Icon::Search} />
                    },
                    Some(Ok(_)) => html! {
                        <>
                            <Table<Column, UseTableData<Column, MemoizedTableModel<OrganizationEntry>>> {header} {entries} />
                            <SimplePagination {pagination} total={*total} position={PaginationPosition::Bottom} />
                        </>
                    },
                }
            }
        </PageSection>
    }
}

#[derive(Clone, PartialEq, Properties)]
pub struct OrganizationPageProps {
    pub id: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OrganizationTab {
    Overview,
    Advisories,
}

#[function_component(OrganizationPage)]
pub fn organization_page(props: &OrganizationPageProps) -> Html {
    let details = use_state_eq(|| None);
    let tab = use_state_eq(|| OrganizationTab::Overview);
    let token = use_latest_access_token().and_then(|token| token.access_token());
    let id = props.id.parse::<uuid::Uuid>().ok();

    {
        let details = details.clone();
        use_effect_with((id, token), move |(id, token)| {
            let cancelled = Rc::new(CancelFlag::new(false));
            if let Some(id) = *id {
                let token = token.clone();
                let pending = cancelled.clone();
                details.set(None);
                spawn_local(async move {
                    let response = api::fetch_organization(id, token.as_deref()).await;
                    if !pending.get() {
                        details.set(Some(match response {
                            Ok(organization) => Ok(Some(organization)),
                            Err(ApiError::Http { status: 404, .. }) => Ok(None),
                            Err(error) => Err(error.to_string()),
                        }));
                    }
                });
            } else {
                details.set(Some(Ok(None)));
            }
            move || cancelled.set(true)
        });
    }

    let onselect = {
        let tab = tab.clone();
        Callback::from(move |selected| tab.set(selected))
    };

    html! {
        <PageSection>
            <Breadcrumb>
                <BreadcrumbRouterItem<AppRoute> to={AppRoute::Organizations}>
                    { "Organizations" }
                </BreadcrumbRouterItem<AppRoute>>
                { for details.as_ref().and_then(|result| result.as_ref().ok())
                    .and_then(Option::as_ref)
                    .map(|organization| html_nested! {
                        <BreadcrumbItem>{ &organization.name }</BreadcrumbItem>
                    }) }
            </Breadcrumb>
            <br />
            {
                match &*details {
                    None => html!(<Bullseye><Spinner /></Bullseye>),
                    Some(Ok(None)) => html!(<EmptyState title="Organization not found" icon={Icon::Search} />),
                    Some(Err(error)) => html! {
                        <Alert title="Failed to load organization" r#type={AlertType::Danger} inline=true>
                            <p>{ error }</p>
                        </Alert>
                    },
                    Some(Ok(Some(organization))) => html! {
                        <>
                            <Title level={Level::H1}>{ &organization.name }</Title>
                            <Tabs<OrganizationTab> selected={*tab} {onselect}>
                                <Tab<OrganizationTab> index={OrganizationTab::Overview} title="Overview">
                                    <div class="pf-v6-u-pt-md">
                                        <DescriptionList>
                                            <DescriptionGroup term="UUID">{ organization.id.to_string() }</DescriptionGroup>
                                            <DescriptionGroup term="CPE key">{ organization.cpe_key.as_deref().unwrap_or(MISSING) }</DescriptionGroup>
                                            <DescriptionGroup term="Website">{ organization.website.as_deref().unwrap_or(MISSING) }</DescriptionGroup>
                                        </DescriptionList>
                                    </div>
                                </Tab<OrganizationTab>>
                                <Tab<OrganizationTab> index={OrganizationTab::Advisories} title="Advisories">
                                    if *tab == OrganizationTab::Advisories {
                                        <OrganizationAdvisories id={organization.id} />
                                    }
                                </Tab<OrganizationTab>>
                            </Tabs<OrganizationTab>>
                        </>
                    },
                }
            }
        </PageSection>
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AdvisoryColumn {
    Identifier,
    Format,
    Published,
    Modified,
}

#[derive(Clone, PartialEq)]
struct AdvisoryEntry(AdvisoryHead);

impl TableEntryRenderer<AdvisoryColumn> for AdvisoryEntry {
    fn render_cell(&self, context: CellContext<'_, AdvisoryColumn>) -> Cell {
        let advisory = &self.0;
        match context.column {
            AdvisoryColumn::Identifier => html! {
                <>
                    { advisory_link(
                        advisory.uuid.strip_prefix("urn:uuid:").unwrap_or(&advisory.uuid),
                        &advisory.identifier,
                        None,
                    ) }
                    if let Some(title) = &advisory.title {
                        <br />
                        <small>{ title }</small>
                    }
                </>
            }
            .into(),
            AdvisoryColumn::Format => html!(
                <Label label={AdvisoryFormat::from_labels(&advisory.labels).label()} compact=true />
            )
            .into(),
            AdvisoryColumn::Published => {
                html!(date(advisory.published.map(|v| v.date_naive()))).into()
            }
            AdvisoryColumn::Modified => {
                html!(date(advisory.modified.map(|v| v.date_naive()))).into()
            }
        }
    }
}

#[derive(Clone, PartialEq, Properties)]
struct OrganizationAdvisoriesProps {
    id: uuid::Uuid,
}

#[function_component(OrganizationAdvisories)]
fn organization_advisories(props: &OrganizationAdvisoriesProps) -> Html {
    let page = use_state_eq(|| None::<Result<Vec<AdvisoryEntry>, String>>);
    let total = use_state_eq(|| None::<usize>);
    let pagination = use_pagination(*total, PaginationControl::default);
    let token = use_latest_access_token().and_then(|token| token.access_token());

    {
        let (page, total) = (page.clone(), total.clone());
        use_effect_with(
            (props.id, pagination.control, token),
            move |(id, control, token)| {
                let (id, control, token) = (*id, *control, token.clone());
                let cancelled = Rc::new(CancelFlag::new(false));
                let pending = cancelled.clone();
                page.set(None);
                spawn_local(async move {
                    let response = api::fetch_organization_advisories(
                        id,
                        control.page * control.per_page,
                        control.per_page,
                        token.as_deref(),
                    )
                    .await;
                    if !pending.get() {
                        page.set(Some(match response {
                            Ok(response) => {
                                total.set(
                                    response.total.and_then(|total| usize::try_from(total).ok()),
                                );
                                Ok(response.items.into_iter().map(AdvisoryEntry).collect())
                            }
                            Err(error) => Err(error.to_string()),
                        }));
                    }
                });
                move || cancelled.set(true)
            },
        );
    }

    let items = use_memo(page.clone(), |page| {
        page.as_ref()
            .and_then(|result| result.as_ref().ok())
            .cloned()
            .unwrap_or_default()
    });
    let (entries, _) = use_table_data(MemoizedTableModel::new(items));
    let header = html_nested! {
        <TableHeader<AdvisoryColumn>>
            <TableColumn<AdvisoryColumn> label="Advisory" index={AdvisoryColumn::Identifier} />
            <TableColumn<AdvisoryColumn> label="Format" index={AdvisoryColumn::Format} />
            <TableColumn<AdvisoryColumn> label="Published" index={AdvisoryColumn::Published} />
            <TableColumn<AdvisoryColumn> label="Modified" index={AdvisoryColumn::Modified} />
        </TableHeader<AdvisoryColumn>>
    };

    html! {
        <div class="pf-v6-u-pt-md">
            {
                match &*page {
                    None => html!(<Bullseye><Spinner /></Bullseye>),
                    Some(Err(error)) => html! {
                        <Alert title="Failed to load issued advisories" r#type={AlertType::Danger} inline=true>
                            <p>{ error }</p>
                        </Alert>
                    },
                    Some(Ok(items)) if items.is_empty() => html! {
                        <EmptyState title="No issued advisories" icon={Icon::InfoCircle} />
                    },
                    Some(Ok(_)) => html! {
                        <>
                            <Toolbar>
                                <ToolbarContent>
                                    <ToolbarItem r#type={ToolbarItemType::Pagination}>
                                        <SimplePagination pagination={pagination.clone()} total={*total} />
                                    </ToolbarItem>
                                </ToolbarContent>
                            </Toolbar>
                            <Table<AdvisoryColumn, UseTableData<AdvisoryColumn, MemoizedTableModel<AdvisoryEntry>>> {header} {entries} />
                            <SimplePagination {pagination} total={*total} position={PaginationPosition::Bottom} />
                        </>
                    },
                }
            }
        </div>
    }
}
