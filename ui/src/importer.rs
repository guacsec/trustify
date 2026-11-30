//! Importers: their state, their runs, and their configuration.

use crate::number::Number;
use crate::{
    AppRoute,
    advisory::{card_grid, field_card},
    api,
    confirm::ConfirmDialog,
    correlation::timestamp,
    model::{Importer, ImporterReport, ImporterState, PaginatedResults, RunReport},
    stored::use_stored_pagination,
};
use monaco_yew::{EditorHandle, MonacoEditor};
use patternfly_yew::prelude::*;
use serde_json::Value;
use std::{collections::HashSet, future::Future, pin::Pin};
use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;
use yew_nested_router::{components::Link, prelude::use_router};
use yew_oauth2::prelude::use_latest_access_token;

/// A change of an importer, resolving to an error message on failure.
type Change = Pin<Box<dyn Future<Output = Result<(), String>>>>;

/// The configuration a new importer starts with.
const TEMPLATE: &str = r#"{
  "sbom": {
    "source": "https://example.com/sboms/",
    "period": "1d",
    "disabled": true
  }
}"#;

/// Reload the page data every few seconds while the page is visible, by bumping `generation`.
#[hook]
fn use_polling(generation: UseStateHandle<u64>) {
    use_effect_with((), move |_| {
        let timer = gloo_timers::callback::Interval::new(5000, move || {
            if !gloo_utils::document().hidden() {
                generation.set(js_sys::Date::now() as u64);
            }
        });
        move || drop(timer)
    });
}

/// Run a change of an importer in the background, reporting its outcome.
fn run(change: Change, on_done: Callback<Result<(), String>>) {
    spawn_local(async move { on_done.emit(change.await) });
}

fn state_cell(importer: &Importer) -> Html {
    if importer.disabled() {
        return html! { <Label label="Disabled" color={Color::Grey} compact=true /> };
    }
    match importer.state {
        ImporterState::Waiting => {
            html! { <Label label="Waiting" color={Color::Blue} compact=true /> }
        }
        ImporterState::Running => {
            let progress = &importer.progress;
            let description = progress.message.clone().unwrap_or("Running".into());
            match (progress.percent, progress.current, progress.total) {
                (Some(value), Some(current), Some(total)) => html! {
                    <Progress
                        {value}
                        {description}
                        value_text={match progress.remaining() {
                            Some(remaining) => format!(
                                "{} of {}, {} left",
                                Number(current as u64),
                                Number(total as u64),
                                remaining
                            ),
                            None => format!(
                                "{} of {}",
                                Number(current as u64),
                                Number(total as u64)
                            ),
                        }}
                        size={ProgressSize::Small}
                    />
                },
                _ => html! { <Label label={description} color={Color::Green} compact=true /> },
            }
        }
    }
}

fn optional_timestamp(value: Option<&time::OffsetDateTime>) -> Html {
    value.map(timestamp).unwrap_or_else(|| html!("-"))
}

#[derive(Clone, PartialEq, Properties)]
struct ActionsProps {
    importer: Importer,
    /// Called with the outcome of a change.
    on_done: Callback<Result<(), String>>,
    /// Called after the importer was deleted.
    on_deleted: Callback<()>,
    /// Show the menu as a kebab, for table rows, instead of an "Actions" toggle.
    #[prop_or_default]
    kebab: bool,
}

/// A menu to enable, run, and delete an importer.
#[function_component(ImporterActions)]
fn importer_actions(props: &ActionsProps) -> Html {
    #[allow(clippy::expect_used)]
    let backdrop = use_backdrop().expect("ImporterActions requires BackdropViewer");
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());
    let name = props.importer.name.clone();

    let enabled = !props.importer.disabled();
    let on_enabled = {
        let (name, token, on_done) = (name.clone(), token.clone(), props.on_done.clone());
        Callback::from(move |()| {
            let enabled = !enabled;
            let (name, token) = (name.clone(), token.clone());
            run(
                Box::pin(async move {
                    api::set_importer_enabled(&name, enabled, token.as_deref())
                        .await
                        .map_err(|e| format!("Failed to change importer {name}: {e}"))
                }),
                on_done.clone(),
            );
        })
    };

    let on_run = {
        let (name, token, on_done) = (name.clone(), token.clone(), props.on_done.clone());
        Callback::from(move |()| {
            let (name, token) = (name.clone(), token.clone());
            run(
                Box::pin(async move {
                    api::force_importer(&name, token.as_deref())
                        .await
                        .map_err(|e| format!("Failed to run importer {name}: {e}"))
                }),
                on_done.clone(),
            );
        })
    };

    let on_delete = {
        let (on_done, on_deleted) = (props.on_done.clone(), props.on_deleted.clone());
        let deleted = name.clone();
        let on_confirm = Callback::from(move |()| {
            let (name, token, on_done, on_deleted) = (
                deleted.clone(),
                token.clone(),
                on_done.clone(),
                on_deleted.clone(),
            );
            spawn_local(async move {
                match api::delete_importer(&name, token.as_deref()).await {
                    Ok(()) => on_deleted.emit(()),
                    Err(e) => on_done.emit(Err(format!("Failed to delete importer {name}: {e}"))),
                }
            });
        });
        Callback::from(move |()| {
            backdrop.open(Backdrop::new(html! {
                <Bullseye plain=true>
                    <ConfirmDialog title="Delete importer?" confirm="Delete" danger=true on_confirm={on_confirm.clone()}>
                        <p>
                            { "The importer " }<strong>{ &name }</strong>
                            { " and its reports will be deleted. Documents it already ingested are kept." }
                        </p>
                    </ConfirmDialog>
                </Bullseye>
            }));
        })
    };

    let (variant, icon, text) = match props.kebab {
        true => (MenuToggleVariant::Plain, Some(html!(Icon::EllipsisV)), None),
        false => (MenuToggleVariant::Default, None, Some(html!("Actions"))),
    };

    html! {
        <Dropdown {variant} {icon} {text} aria_label="Actions" position={Position::Right}>
            <MenuAction onclick={on_enabled}>{ if enabled { "Disable" } else { "Enable" } }</MenuAction>
            <MenuAction
                onclick={on_run}
                disabled={!enabled || props.importer.state == ImporterState::Running}
            >
                { "Run now" }
            </MenuAction>
            <ListDivider />
            <MenuAction onclick={on_delete} danger=true>{ "Delete" }</MenuAction>
        </Dropdown>
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Column {
    Name,
    Kind,
    Source,
    Period,
    State,
    LastRun,
    LastSuccess,
    Actions,
}

#[function_component(ImporterListPage)]
pub fn importer_list_page() -> Html {
    #[allow(clippy::expect_used)]
    let backdrop = use_backdrop().expect("ImporterListPage requires BackdropViewer");
    let importers = use_state(|| None::<PaginatedResults<Importer>>);
    let error = use_state(|| None::<String>);
    let generation = use_state(|| 0u64);
    let total = importers.as_ref().and_then(|r| r.total).map(|t| t as usize);
    let pagination = use_stored_pagination("importers", total);
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    use_polling(generation.clone());

    {
        let (importers, error) = (importers.clone(), error.clone());
        use_effect_with(
            (*generation, pagination.control, token.clone()),
            move |(_, control, token)| {
                let (control, token) = (*control, token.clone());
                spawn_local(async move {
                    match api::fetch_importers(
                        control.page * control.per_page,
                        control.per_page,
                        token.as_deref(),
                    )
                    .await
                    {
                        Ok(result) => importers.set(Some(result)),
                        Err(e) => error.set(Some(format!("Failed to load the importers: {e}"))),
                    }
                });
            },
        );
    }

    let reload = {
        let generation = generation.clone();
        Callback::from(move |()| generation.set(js_sys::Date::now() as u64))
    };

    let on_done = {
        let (error, reload) = (error.clone(), reload.clone());
        Callback::from(move |result: Result<(), String>| {
            error.set(result.err());
            reload.emit(());
        })
    };

    let on_add = {
        let reload = reload.clone();
        Callback::from(move |_: MouseEvent| {
            backdrop.open(Backdrop::new(html! {
                <Bullseye plain=true><CreateImporter on_saved={reload.clone()} /></Bullseye>
            }));
        })
    };

    let header = html_nested! {
        <TableHeader<Column>>
            <TableColumn<Column> label="Name" index={Column::Name} />
            <TableColumn<Column> label="Type" index={Column::Kind} />
            <TableColumn<Column> label="Source" index={Column::Source} />
            <TableColumn<Column> label="Period" index={Column::Period} />
            <TableColumn<Column> label="State" index={Column::State} />
            <TableColumn<Column> label="Last run" index={Column::LastRun} />
            <TableColumn<Column> label="Last success" index={Column::LastSuccess} />
            <TableColumn<Column> label="" index={Column::Actions} />
        </TableHeader<Column>>
    };

    html! {
        <PageSection><Stack gutter=true>
            <Title level={Level::H1}>{ "Importers" }</Title>
            <p>{ "Importers periodically fetch documents from a source and ingest them." }</p>
            if let Some(err) = &*error {
                <Alert title="Error" r#type={AlertType::Danger} inline=true><p>{ err }</p></Alert>
            }
            <Toolbar>
                <ToolbarContent>
                    <ToolbarItem>
                        <Button variant={ButtonVariant::Primary} onclick={on_add}>{ "Add importer" }</Button>
                    </ToolbarItem>
                    <ToolbarItem r#type={ToolbarItemType::Pagination}>
                        <SimplePagination pagination={pagination.clone()} {total} />
                    </ToolbarItem>
                </ToolbarContent>
            </Toolbar>
            if let Some(PaginatedResults { items: importers, .. }) = &*importers {
                if importers.is_empty() {
                    <EmptyState title="No importers" icon={Icon::Cubes} size={Size::Large}>
                        { "Documents are only ingested when uploaded. Add an importer to fetch them from a source." }
                    </EmptyState>
                } else {
                    <ComposableTable mode={TableMode::Compact}>
                        { header }
                        <TableBody>
                            { for importers.iter().map(|importer| html! {
                                <TableRow key={importer.name.clone()}>
                                    <TableData data_label="Name">
                                        <Link<AppRoute> to={AppRoute::Importer { name: importer.name.clone() }}>{ &importer.name }</Link<AppRoute>>
                                    </TableData>
                                    <TableData data_label="Type">{ importer.kind() }</TableData>
                                    <TableData data_label="Source"><span class="trustify-break-all">{ importer.text("source") }</span></TableData>
                                    <TableData data_label="Period">{ importer.text("period") }</TableData>
                                    <TableData data_label="State">{ state_cell(importer) }</TableData>
                                    <TableData data_label="Last run">
                                        { optional_timestamp(importer.last_run.as_ref()) }
                                        if importer.last_error.is_some() {
                                            { " " }<Label label="Failed" color={Color::Red} compact=true />
                                        }
                                    </TableData>
                                    <TableData data_label="Last success">{ optional_timestamp(importer.last_success.as_ref()) }</TableData>
                                    <TableData action=true>
                                        <ImporterActions importer={importer.clone()} on_done={on_done.clone()} on_deleted={reload.clone()} kebab=true />
                                    </TableData>
                                </TableRow>
                            }) }
                        </TableBody>
                    </ComposableTable>
                }
            } else if error.is_none() {
                <Bullseye><Spinner /></Bullseye>
            }
        </Stack></PageSection>
    }
}

#[derive(Clone, PartialEq, Properties)]
struct JsonEditorProps {
    text: AttrValue,
    on_ready: Callback<EditorHandle>,
}

#[function_component(JsonEditor)]
fn json_editor(props: &JsonEditorProps) -> Html {
    html! {
        <MonacoEditor class="trustify-config-editor" style="height: 50vh;" language="json" initial_value={props.text.clone()} on_ready={props.on_ready.clone()} />
    }
}

/// Parse the text of an editor as JSON.
fn parse_config(model: Option<&EditorHandle>) -> Result<Value, String> {
    let model = model.ok_or_else(|| "Editor is not ready".to_string())?;
    let text = model
        .value()
        .map_err(|e| format!("Unable to read configuration: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("Invalid JSON: {e}"))
}

#[derive(Clone, PartialEq, Properties)]
struct CreateImporterProps {
    on_saved: Callback<()>,
}

/// A modal creating an importer.
#[function_component(CreateImporter)]
fn create_importer(props: &CreateImporterProps) -> Html {
    #[allow(clippy::expect_used)]
    let backdrop = use_backdrop().expect("CreateImporter requires BackdropViewer");
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());
    let name = use_state(String::new);
    let error = use_state(|| None::<String>);
    let saving = use_state(|| false);
    let model = use_mut_ref(|| None::<EditorHandle>);
    let on_ready = {
        let model = model.clone();
        Callback::from(move |handle| *model.borrow_mut() = Some(handle))
    };

    let save = {
        let (name, error, saving, model) =
            (name.clone(), error.clone(), saving.clone(), model.clone());
        let (backdrop, on_saved) = (backdrop.clone(), props.on_saved.clone());
        Callback::from(move |_: MouseEvent| {
            let name = name.trim().to_string();
            if *saving || name.is_empty() {
                return;
            }
            let config = match parse_config(model.borrow().as_ref()) {
                Ok(config) => config,
                Err(e) => return error.set(Some(e)),
            };
            let (token, error, saving, backdrop, on_saved) = (
                token.clone(),
                error.clone(),
                saving.clone(),
                backdrop.clone(),
                on_saved.clone(),
            );
            saving.set(true);
            spawn_local(async move {
                match api::create_importer(&name, &config, token.as_deref()).await {
                    Ok(()) => {
                        backdrop.close();
                        on_saved.emit(());
                    }
                    Err(e) => error.set(Some(e.to_string())),
                }
                saving.set(false);
            });
        })
    };

    let close = Callback::from(move |_: MouseEvent| backdrop.close());
    let footer = html! {
        <>
            <Button variant={ButtonVariant::Primary} onclick={save} disabled={*saving || name.trim().is_empty()}>{ "Add" }</Button>
            <Button variant={ButtonVariant::Link} onclick={close} disabled={*saving}>{ "Cancel" }</Button>
        </>
    };

    html! {
        <Modal variant={ModalVariant::Large} aria_labelledby="create-importer-title">
            <ModalHeader title="Add importer" title_id="create-importer-title" />
            <ModalBody>
            <Form onsubmit={Callback::from(|e: SubmitEvent| e.prevent_default())}>
                if let Some(err) = &*error {
                    <Alert title="Unable to save" r#type={AlertType::Danger} inline=true><p>{ err }</p></Alert>
                }
                <FormGroup label="Name" required=true>
                    <label class="pf-v6-screen-reader" for="create-importer-name">{"Name"}</label>
                    <TextInput id="create-importer-name" value={(*name).clone()} onchange={{ let name = name.clone(); Callback::from(move |v: String| name.set(v)) }} />
                </FormGroup>
                <FormGroup label="Configuration (JSON)" required=true>
                    <JsonEditor text={TEMPLATE} {on_ready} />
                </FormGroup>
            </Form>
            </ModalBody>
            <ModalFooter>{ footer }</ModalFooter>
        </Modal>
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ImporterTab {
    LastRun,
    Reports,
    Configuration,
}

#[derive(Clone, PartialEq, Properties)]
pub struct ImporterPageProps {
    pub name: String,
}

#[function_component(ImporterPage)]
pub fn importer_page(props: &ImporterPageProps) -> Html {
    let importer = use_state(|| None::<Importer>);
    let error = use_state(|| None::<String>);
    let generation = use_state(|| 0u64);
    let tab = use_state_eq(|| ImporterTab::LastRun);
    let router = use_router::<AppRoute>();
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    use_polling(generation.clone());

    {
        let (importer, error) = (importer.clone(), error.clone());
        use_effect_with(
            (props.name.clone(), *generation, token.clone()),
            move |(name, _, token)| {
                let (name, token) = (name.clone(), token.clone());
                spawn_local(async move {
                    match api::fetch_importer(&name, token.as_deref()).await {
                        Ok((result, _)) => importer.set(Some(result)),
                        Err(e) => error.set(Some(format!("Failed to load the importer: {e}"))),
                    }
                });
            },
        );
    }

    let on_done = {
        let (error, generation) = (error.clone(), generation.clone());
        Callback::from(move |result: Result<(), String>| {
            error.set(result.err());
            generation.set(js_sys::Date::now() as u64);
        })
    };
    let on_deleted = Callback::from(move |()| {
        if let Some(router) = &router {
            router.push(AppRoute::Importers);
        }
    });
    let onselect = {
        let tab = tab.clone();
        Callback::from(move |value| tab.set(value))
    };

    html! {
        <PageSection><Stack gutter=true>
            <Content>
                <Link<AppRoute> to={AppRoute::Importers}>{ "Importers" }</Link<AppRoute>>
            </Content>
            <Flex modifiers={[FlexModifier::Align(Alignment::Center)]}>
                <FlexItem><Title level={Level::H1}>{ &props.name }</Title></FlexItem>
                { for importer.as_ref().map(|importer| html_nested! {
                    <FlexItem modifiers={[FlexModifier::Align(Alignment::Right)]}>
                        <ImporterActions importer={importer.clone()} {on_done} {on_deleted} />
                    </FlexItem>
                }) }
            </Flex>
            if let Some(err) = &*error {
                <Alert title="Error" r#type={AlertType::Danger} inline=true><p>{ err }</p></Alert>
            }
            if let Some(importer) = &*importer {
                { card_grid([
                    field_card("Importer", html! {
                        <>
                            <DescriptionGroup term="Type">{ importer.kind() }</DescriptionGroup>
                            <DescriptionGroup term="Source">
                                <span class="trustify-break-all">{ importer.text("source") }</span>
                            </DescriptionGroup>
                            <DescriptionGroup term="Period">{ importer.text("period") }</DescriptionGroup>
                            if !importer.text("description").is_empty() {
                                <DescriptionGroup term="Description">{ importer.text("description") }</DescriptionGroup>
                            }
                        </>
                    }),
                    field_card("Status", html! {
                        <>
                            <DescriptionGroup term="State">{ state_cell(importer) }</DescriptionGroup>
                            if importer.state == ImporterState::Running {
                                if let Some(eta) = &importer.progress.estimated_completion {
                                    <DescriptionGroup term="Estimated completion">{ timestamp(eta) }</DescriptionGroup>
                                }
                            }
                            <DescriptionGroup term="Last run">{ optional_timestamp(importer.last_run.as_ref()) }</DescriptionGroup>
                            <DescriptionGroup term="Last success">{ optional_timestamp(importer.last_success.as_ref()) }</DescriptionGroup>
                        </>
                    }),
                ]) }
                if let Some(err) = &importer.last_error {
                    <Alert title="The last run failed" r#type={AlertType::Danger} inline=true>
                        <p class="trustify-break-all">{ err }</p>
                    </Alert>
                }
                <Tabs<ImporterTab> detached=true selected={*tab} {onselect}>
                    <Tab<ImporterTab> index={ImporterTab::LastRun} title="Last run" />
                    <Tab<ImporterTab> index={ImporterTab::Reports} title="Reports" />
                    <Tab<ImporterTab> index={ImporterTab::Configuration} title="Configuration" />
                </Tabs<ImporterTab>>
                <div>
                    { match *tab {
                        ImporterTab::LastRun => html! { <LastRun name={props.name.clone()} generation={*generation} /> },
                        ImporterTab::Reports => html! { <Reports name={props.name.clone()} generation={*generation} /> },
                        ImporterTab::Configuration => html! { <Configuration name={props.name.clone()} /> },
                    } }
                </div>
            } else if error.is_none() {
                <Bullseye><Spinner /></Bullseye>
            }
        </Stack></PageSection>
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum ReportColumn {
    Toggle,
    Created,
    Result,
    Items,
    Errors,
    Warnings,
}

#[derive(Clone, PartialEq, Properties)]
struct ReportsProps {
    name: String,
    /// Reloads the reports when it changes.
    generation: u64,
}

#[derive(Clone, PartialEq, Properties)]
struct RunMessagesProps {
    report: RunReport,
}

/// The messages of a run, as a table.
#[function_component(RunMessages)]
fn run_messages(props: &RunMessagesProps) -> Html {
    let total = props.report.messages().count();
    let pagination = use_pagination(Some(total), Default::default);
    let offset = pagination.control.page * pagination.control.per_page;

    if total == 0 {
        return html! {
            <EmptyState title="No messages" icon={Icon::CheckCircle} size={Size::Small}>
                { "The run reported no errors or warnings." }
            </EmptyState>
        };
    }

    let header = html_nested! {
        <TableHeader<MessageColumn>>
            <TableColumn<MessageColumn> label="Severity" index={MessageColumn::Severity} />
            <TableColumn<MessageColumn> label="Phase" index={MessageColumn::Phase} />
            <TableColumn<MessageColumn> label="File" index={MessageColumn::File} />
            <TableColumn<MessageColumn> label="Message" index={MessageColumn::Message} />
        </TableHeader<MessageColumn>>
    };

    html! {
        <>
            <Toolbar>
                <ToolbarContent>
                    <ToolbarItem r#type={ToolbarItemType::Pagination}>
                        <SimplePagination pagination={pagination.clone()} total={Some(total)} />
                    </ToolbarItem>
                </ToolbarContent>
            </Toolbar>
            <ComposableTable mode={TableMode::Compact}>
                { header }
                <TableBody>
                    { for props.report.messages().skip(offset).take(pagination.control.per_page).map(|(phase, file, m)| {
                        let color = match m.severity.as_str() {
                            "error" => Color::Red,
                            _ => Color::Orange,
                        };
                        html! {
                            <TableRow>
                                <TableData data_label="Severity"><Label label={m.severity.clone()} {color} compact=true /></TableData>
                                <TableData data_label="Phase">{ phase }</TableData>
                                <TableData data_label="File"><span class="trustify-break-all">{ file }</span></TableData>
                                <TableData data_label="Message">{ &m.message }</TableData>
                            </TableRow>
                        }
                    }) }
                </TableBody>
            </ComposableTable>
        </>
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum MessageColumn {
    Severity,
    Phase,
    File,
    Message,
}

#[derive(Clone, PartialEq, Properties)]
struct LastRunProps {
    name: String,
    /// Reloads the run when it changes.
    generation: u64,
}

/// The report of the most recent run.
#[function_component(LastRun)]
fn last_run(props: &LastRunProps) -> Html {
    let report = use_state(|| None::<Option<ImporterReport>>);
    let error = use_state(|| None::<String>);
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    {
        let (report, error) = (report.clone(), error.clone());
        use_effect_with(
            (props.name.clone(), props.generation, token.clone()),
            move |(name, _, token)| {
                let (name, token) = (name.clone(), token.clone());
                spawn_local(async move {
                    match api::fetch_importer_reports(&name, 0, 1, token.as_deref()).await {
                        Ok(result) => {
                            report.set(Some(result.items.into_iter().next()));
                            error.set(None);
                        }
                        Err(e) => error.set(Some(format!("Failed to load the last run: {e}"))),
                    }
                });
            },
        );
    }

    html! {
        <Stack gutter=true>
            if let Some(err) = &*error {
                <Alert title="Error" r#type={AlertType::Danger} inline=true><p>{ err }</p></Alert>
            }
            { match &*report {
                None if error.is_none() => html! { <Bullseye><Spinner /></Bullseye> },
                None => html!(),
                Some(None) => html! {
                    <EmptyState title="No runs" icon={Icon::Search} size={Size::Large}>
                        { "The importer has not completed a run yet." }
                    </EmptyState>
                },
                Some(Some(report)) => run_details(report),
            } }
        </Stack>
    }
}

/// The result of an importer run.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum RunResult {
    /// The run itself failed.
    Failed,
    /// The run completed, possibly reporting problems with individual files.
    Completed(Outcome),
}

/// The outcome of a completed importer run.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Outcome {
    Success,
    /// Errors were reported, e.g. for files which couldn't be processed.
    WithErrors,
    /// Warnings, but no errors, were reported.
    WithWarnings,
}

impl RunResult {
    fn of(report: &ImporterReport) -> Self {
        match report.error {
            Some(_) => Self::Failed,
            None => Self::Completed(Outcome::of(report.report.as_ref())),
        }
    }

    fn label(self) -> Html {
        let (label, color) = match self {
            Self::Failed => ("Failed", Color::Red),
            Self::Completed(Outcome::WithErrors) => ("Completed with errors", Color::Orange),
            Self::Completed(Outcome::WithWarnings) => ("Completed with warnings", Color::Yellow),
            Self::Completed(Outcome::Success) => ("Succeeded", Color::Green),
        };
        html! { <Label {label} {color} compact=true /> }
    }
}

impl Outcome {
    fn of(run: Option<&RunReport>) -> Self {
        let has = |severity: &str| {
            run.is_some_and(|run| run.messages().any(|(_, _, m)| m.severity == severity))
        };
        match (has("error"), has("warning")) {
            (true, _) => Self::WithErrors,
            (false, true) => Self::WithWarnings,
            (false, false) => Self::Success,
        }
    }
}

/// The number of messages of a severity (e.g. `error`) in a run.
fn message_count(run: Option<&RunReport>, severity: &str) -> String {
    run.map(|r| {
        r.messages()
            .filter(|(_, _, m)| m.severity == severity)
            .count()
    })
    .map(|count| Number(count as u64).to_string())
    .unwrap_or_else(|| Number(0).to_string())
}

fn run_details(report: &ImporterReport) -> Html {
    let run = report.report.as_ref();
    let count = |severity| message_count(run, severity);
    html! {
        <>
            { card_grid([
                field_card("Run", html! {
                    <>
                        <DescriptionGroup term="Result">{ RunResult::of(report).label() }</DescriptionGroup>
                        <DescriptionGroup term="Finished">{ timestamp(&report.creation) }</DescriptionGroup>
                        if let Some(run) = run {
                            <DescriptionGroup term="Started">{ timestamp(&run.start_date) }</DescriptionGroup>
                            <DescriptionGroup term="Duration">{ format!("{:.1}", run.end_date - run.start_date) }</DescriptionGroup>
                        }
                    </>
                }),
                field_card("Results", html! {
                    <>
                        <DescriptionGroup term="Items">{ run.map(|r| Number(r.number_of_items).to_string()).unwrap_or("-".into()) }</DescriptionGroup>
                        <DescriptionGroup term="Errors">{ count("error") }</DescriptionGroup>
                        <DescriptionGroup term="Warnings">{ count("warning") }</DescriptionGroup>
                    </>
                }),
            ]) }
            if let Some(err) = &report.error {
                <Alert title="The run failed" r#type={AlertType::Danger} inline=true>
                    <p class="trustify-break-all">{ err }</p>
                </Alert>
            }
            if let Some(run) = run {
                <RunMessages report={run.clone()} />
            }
        </>
    }
}

#[function_component(Reports)]
fn reports(props: &ReportsProps) -> Html {
    let reports = use_state(|| None::<PaginatedResults<ImporterReport>>);
    let expanded_ids = use_state(HashSet::<String>::new);
    let error = use_state(|| None::<String>);
    let total = reports.as_ref().and_then(|r| r.total).map(|t| t as usize);
    let pagination = use_stored_pagination("importer-reports", total);
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    {
        let (reports, error) = (reports.clone(), error.clone());
        use_effect_with(
            (
                props.name.clone(),
                props.generation,
                pagination.control,
                token.clone(),
            ),
            move |(name, _, control, token)| {
                let (name, control, token) = (name.clone(), *control, token.clone());
                spawn_local(async move {
                    match api::fetch_importer_reports(
                        &name,
                        control.page * control.per_page,
                        control.per_page,
                        token.as_deref(),
                    )
                    .await
                    {
                        Ok(result) => {
                            reports.set(Some(result));
                            error.set(None);
                        }
                        Err(e) => error.set(Some(format!("Failed to load the reports: {e}"))),
                    }
                });
            },
        );
    }

    let header = html_nested! {
        <TableHeader<ReportColumn>>
            // the expand toggles
            <TableColumn<ReportColumn> label="" index={ReportColumn::Toggle} />
            <TableColumn<ReportColumn> label="Created" index={ReportColumn::Created} />
            <TableColumn<ReportColumn> label="Result" index={ReportColumn::Result} />
            <TableColumn<ReportColumn> label="Items" index={ReportColumn::Items} />
            <TableColumn<ReportColumn> label="Errors" index={ReportColumn::Errors} />
            <TableColumn<ReportColumn> label="Warnings" index={ReportColumn::Warnings} />
        </TableHeader<ReportColumn>>
    };

    html! {
        <>
            if let Some(err) = &*error {
                <Alert title="Error" r#type={AlertType::Danger} inline=true><p>{ err }</p></Alert>
            }
            <Toolbar>
                <ToolbarContent>
                    <ToolbarItem r#type={ToolbarItemType::Pagination}>
                        <SimplePagination pagination={pagination.clone()} {total} />
                    </ToolbarItem>
                </ToolbarContent>
            </Toolbar>
            // the items, errors and warnings
            <ComposableTable mode={TableMode::Compact} class={classes!("trustify-numeric-4", "trustify-numeric-5", "trustify-numeric-6")}>
                { header }
                { for reports.iter().flat_map(|r| &r.items).map(|report| {
                    let run = report.report.as_ref();
                    let expanded = expanded_ids.contains(&report.id);
                    let ontoggle = {
                        let (expanded_ids, id) = (expanded_ids.clone(), report.id.clone());
                        Callback::from(move |()| {
                            let mut ids = (*expanded_ids).clone();
                            if !ids.remove(&id) {
                                ids.insert(id.clone());
                            }
                            expanded_ids.set(ids);
                        })
                    };
                    html! {
                        <TableBody key={report.id.clone()} {expanded}>
                            <TableRow>
                                <TableData expandable={ExpandParams { r#type: ExpandType::Row, expanded, ontoggle }} />
                                <TableData data_label="Created">{ timestamp(&report.creation) }</TableData>
                                <TableData data_label="Result">{ RunResult::of(report).label() }</TableData>
                                <TableData data_label="Items">{ run.map(|r| Number(r.number_of_items).to_string()).unwrap_or("-".into()) }</TableData>
                                <TableData data_label="Errors">{ message_count(run, "error") }</TableData>
                                <TableData data_label="Warnings">{ message_count(run, "warning") }</TableData>
                            </TableRow>
                            <TableRow expandable=true {expanded}>
                                <TableData colspan={6}>
                                    <ExpandableRowContent>
                                        // only rendered when expanded, as a run can have many messages
                                        if expanded {
                                            <Stack gutter=true>{ run_details(report) }</Stack>
                                        }
                                    </ExpandableRowContent>
                                </TableData>
                            </TableRow>
                        </TableBody>
                    }
                }) }
            </ComposableTable>
            if reports.as_ref().is_some_and(|r| r.items.is_empty()) {
                <EmptyState title="No reports" icon={Icon::Search} size={Size::Large}>
                    { "The importer has not completed a run yet." }
                </EmptyState>
            }
        </>
    }
}

#[derive(Clone, PartialEq, Properties)]
struct ConfigurationProps {
    name: String,
}

/// The editable configuration of an importer.
///
/// Loaded once, with its revision: saving fails if the importer changed meanwhile, which
/// includes the state updates of a run.
#[function_component(Configuration)]
fn configuration(props: &ConfigurationProps) -> Html {
    let loaded = use_state(|| None::<(String, Option<String>)>);
    let error = use_state(|| None::<String>);
    let saved = use_state(|| false);
    // bumped to reload the configuration
    let generation = use_state(|| 0u32);
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    {
        let (loaded, error) = (loaded.clone(), error.clone());
        let token = token.clone();
        use_effect_with((props.name.clone(), *generation), move |(name, _)| {
            let name = name.clone();
            loaded.set(None);
            spawn_local(async move {
                match api::fetch_importer(&name, token.as_deref()).await {
                    Ok((importer, revision)) => {
                        let text = serde_json::to_string_pretty(&importer.configuration)
                            .unwrap_or_default();
                        loaded.set(Some((text, revision)));
                    }
                    Err(e) => error.set(Some(format!("Failed to load the configuration: {e}"))),
                }
            });
        });
    }

    let reload = {
        let (generation, error, saved) = (generation.clone(), error.clone(), saved.clone());
        Callback::from(move |_: MouseEvent| {
            error.set(None);
            saved.set(false);
            generation.set(generation.wrapping_add(1));
        })
    };
    // reload for the new revision, keeping the message
    let on_saved = {
        let (generation, error, saved) = (generation.clone(), error.clone(), saved.clone());
        Callback::from(move |()| {
            error.set(None);
            saved.set(true);
            generation.set(generation.wrapping_add(1));
        })
    };

    html! {
        <Stack gutter=true>
            if let Some(err) = &*error {
                <Alert title="Unable to save" r#type={AlertType::Danger} inline=true><p>{ err }</p></Alert>
            }
            if *saved {
                <Alert title="Configuration saved" r#type={AlertType::Success} inline=true />
            }
            if let Some((text, revision)) = &*loaded {
                <ConfigurationEditor
                    key={*generation}
                    name={props.name.clone()}
                    text={text.clone()}
                    revision={revision.clone()}
                    {error}
                    {on_saved}
                    {reload}
                />
            } else if error.is_none() {
                <Bullseye><Spinner /></Bullseye>
            }
        </Stack>
    }
}

#[derive(Clone, PartialEq, Properties)]
struct ConfigurationEditorProps {
    name: String,
    text: String,
    revision: Option<String>,
    error: UseStateHandle<Option<String>>,
    on_saved: Callback<()>,
    reload: Callback<MouseEvent>,
}

#[function_component(ConfigurationEditor)]
fn configuration_editor(props: &ConfigurationEditorProps) -> Html {
    let model = use_mut_ref(|| None::<EditorHandle>);
    let on_ready = {
        let model = model.clone();
        Callback::from(move |handle| *model.borrow_mut() = Some(handle))
    };
    let saving = use_state(|| false);
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    let save = {
        let (name, revision) = (props.name.clone(), props.revision.clone());
        let (error, on_saved, saving, model) = (
            props.error.clone(),
            props.on_saved.clone(),
            saving.clone(),
            model.clone(),
        );
        Callback::from(move |_: MouseEvent| {
            let config = match parse_config(model.borrow().as_ref()) {
                Ok(config) => config,
                Err(e) => return error.set(Some(e)),
            };
            let (name, revision, token) = (name.clone(), revision.clone(), token.clone());
            let (error, on_saved, saving) = (error.clone(), on_saved.clone(), saving.clone());
            saving.set(true);
            spawn_local(async move {
                match api::update_importer(&name, revision.as_deref(), &config, token.as_deref())
                    .await
                {
                    Ok(()) => on_saved.emit(()),
                    Err(api::ApiError::Http { status: 412, .. }) => error.set(Some(
                        "The importer changed since it was loaded, e.g. by a run. Reload, and apply your changes again."
                            .into(),
                    )),
                    Err(e) => error.set(Some(e.to_string())),
                }
                saving.set(false);
            });
        })
    };

    html! {
        <>
            <Toolbar>
                <ToolbarContent>
                    <ToolbarItem>
                        <Button variant={ButtonVariant::Primary} onclick={save} disabled={*saving}>{ "Save" }</Button>
                    </ToolbarItem>
                    <ToolbarItem>
                        <Button variant={ButtonVariant::Secondary} onclick={props.reload.clone()} disabled={*saving}>{ "Reload" }</Button>
                    </ToolbarItem>
                </ToolbarContent>
            </Toolbar>
            <JsonEditor text={props.text.clone()} {on_ready} />
        </>
    }
}

#[cfg(test)]
mod test {
    use super::parse_config;

    #[test]
    fn configuration_requires_ready_editor() {
        assert_eq!(parse_config(None).unwrap_err(), "Editor is not ready");
    }
}
