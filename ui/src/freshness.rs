//! Settings freshness and the automatically scheduled, durable background refreshes.
use crate::number::Number;
use crate::{
    AppRoute, api, confirm::ConfirmDialog, correlation::timestamp, stored::use_stored_pagination,
};
use patternfly_yew::prelude::*;
use std::{cell::Cell, rc::Rc};
use time::{Duration, OffsetDateTime};
use trustify_api::correlation::*;
use uuid::Uuid;
use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;
use yew_nested_router::components::Link;
use yew_oauth2::prelude::use_latest_access_token;

pub fn status_label(status: FreshnessStatus) -> &'static str {
    match status {
        FreshnessStatus::Current => "Current",
        FreshnessStatus::Stale => "Outdated",
        FreshnessStatus::Unknown => "Not yet checked",
    }
}

fn freshness_badge(freshness: &ExtractionFreshness) -> Html {
    let color = match freshness.status {
        FreshnessStatus::Current => Color::Green,
        FreshnessStatus::Stale => Color::Orange,
        FreshnessStatus::Unknown => Color::Grey,
    };
    html! { <Label label={status_label(freshness.status)} {color} compact=true /> }
}

/// Whether `job` is refreshing results up to the revision `freshness` requires.
pub fn is_refreshing(job: Option<&RefreshJob>, freshness: &ExtractionFreshness) -> bool {
    job.is_some_and(|job| {
        matches!(
            job.status,
            RefreshJobStatus::Queued | RefreshJobStatus::Running
        ) && job.revision >= freshness.required_revision
    })
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Column {
    Sbom,
    Packages,
    Status,
    LastRefresh,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusTab {
    SbomExtraction,
    AdvisoryExtraction,
    Verdicts,
    PendingDocuments,
}

fn tab_title(title: &'static str, pending: Option<u64>) -> Html {
    html! {
        <>
            { title }
            if let Some(pending) = pending {
                { " " }
                <Badge class="pf-v6-u-ml-xs" read={pending == 0}>
                    { Number(pending) }
                    <span class="pf-v6-screen-reader">{ " pending" }</span>
                </Badge>
            }
        </>
    }
}

#[derive(Clone, PartialEq)]
struct View {
    overview: FreshnessOverview,
    verdicts_current: Option<u64>,
    documents: Vec<FreshnessDocument>,
    total: Option<usize>,
    /// Failures of the latest job, loaded only when it has any.
    failures: Option<RefreshJobDetails>,
    /// What the documents and failures were loaded for, to skip unchanged reloads.
    loaded: Loaded,
}

/// The inputs the documents and failures depend on. The overview is polled; the other
/// requests are only repeated when their inputs change.
#[derive(Clone, PartialEq)]
struct Loaded {
    documents: (usize, usize, i64, u64, u64, u64, u64),
    failures: Option<(Uuid, u64, usize)>,
}

impl Loaded {
    fn new(overview: &FreshnessOverview, offset: usize, limit: usize, failure_page: usize) -> Self {
        Self {
            // Document states change only together with these counters.
            documents: (
                offset,
                limit,
                overview.revision,
                overview.total,
                overview.current,
                overview.stale,
                overview.unknown,
            ),
            failures: overview
                .latest_job
                .as_ref()
                .filter(|job| job.failed > 0)
                .map(|job| (job.id, job.failed, failure_page)),
        }
    }
}

/// Whether the job is still queued or running.
fn is_active(job: &RefreshJob) -> bool {
    matches!(
        job.status,
        RefreshJobStatus::Queued | RefreshJobStatus::Running
    )
}

/// A coarse, human readable duration such as "about 2 h 15 min".
fn approximate(duration: Duration) -> String {
    let minutes = duration.whole_minutes();
    match minutes {
        ..1 => "less than a minute".to_string(),
        1..60 => format!("about {minutes} min"),
        60..1440 => format!("about {} h {} min", minutes / 60, minutes % 60),
        _ => format!("about {} d {} h", minutes / 1440, minutes % 1440 / 60),
    }
}

/// The remaining time of an active job, measured against the server's clock.
fn eta(job: &RefreshJob, checked_at: OffsetDateTime) -> String {
    match job.estimated_completion_at {
        Some(at) => format!("{} remaining", approximate(at - checked_at)),
        None => "Estimating remaining time…".to_string(),
    }
}

/// The state of a processing stage.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StageState {
    CaughtUp,
    Processing,
    Retrying,
    Unavailable,
}

impl StageState {
    /// Derive the state from outstanding and failed work.
    fn of(pending: u64, failed: u64) -> Self {
        match (pending, failed) {
            (_, 1..) => Self::Retrying,
            (0, 0) => Self::CaughtUp,
            _ => Self::Processing,
        }
    }

    fn label(self) -> Html {
        let (text, color) = match self {
            Self::CaughtUp => ("Caught up", Color::Green),
            Self::Processing => ("Processing", Color::Blue),
            Self::Retrying => ("Retrying failures", Color::Orange),
            Self::Unavailable => ("Unavailable", Color::Grey),
        };
        html! { <Label label={text} {color} compact=true /> }
    }
}

/// A stage's state, and its overall progress below.
fn summary_card(title: &'static str, state: StageState, progress: Html) -> Html {
    html! {
        <GridItem cols={[12.all(), 4.md()]}>
            <Card size={CardSize::Compact} full_height=true>
                <CardTitle>{ title }</CardTitle>
                <CardBody>
                    <Stack gutter=true>
                        <StackItem>{ state.label() }</StackItem>
                        <StackItem>{ progress }</StackItem>
                    </Stack>
                </CardBody>
            </Card>
        </GridItem>
    }
}

/// How many of all SBOMs are current in a stage, while some are pending. Without a total (from
/// servers not reporting it), only the pending ones.
fn coverage(description: &'static str, pending: u64, total: u64, failed: u64) -> Html {
    if total == 0 {
        return self::pending(pending);
    }
    if pending == 0 {
        return Html::default();
    }
    let done = total.saturating_sub(pending);
    let variant = match failed {
        0 => ProgressVariant::Default,
        _ => ProgressVariant::Warning,
    };
    html! {
        <Progress
            value={done as f64 / total as f64}
            {description}
            {variant}
            value_text={format!("{} of {}", Number(done), Number(total))}
            size={ProgressSize::Small}
        />
    }
}

/// Outstanding work without a known total, e.g. "1,234 pending".
fn pending(count: u64) -> Html {
    match count {
        0 => Html::default(),
        count => html! { <>{ Number(count) }{ " pending" }</> },
    }
}

fn summary(overview: &FreshnessOverview, verdicts_current: Option<u64>) -> Html {
    let sbom_failures = overview
        .latest_job
        .as_ref()
        .filter(|_| overview.needs_refresh > 0)
        .map_or(0, |job| job.failed);
    let sbom = StageState::of(overview.needs_refresh, sbom_failures);
    let advisory = overview
        .extraction_lag
        .as_ref()
        .map_or(StageState::Unavailable, |lag| {
            StageState::of(lag.pending_advisories, lag.failed)
        });
    let lag = &overview.verdict_lag;
    let verdict_pending = verdicts_current.map_or(lag.pending, |current| {
        overview.total.saturating_sub(current)
    });
    let verdict_progress = match verdicts_current {
        Some(_) => coverage(
            "SBOMs with current verdicts",
            verdict_pending,
            overview.total,
            lag.failed,
        ),
        None => pending(lag.pending),
    };
    let verdict = StageState::of(verdict_pending, lag.failed);
    html! {
        <section aria-label="Correlation summary">
            <Grid gutter=true>
                { summary_card("SBOM extraction", sbom, coverage("SBOMs extracted with current settings", overview.needs_refresh, overview.total, sbom_failures)) }
                { summary_card("Advisory extraction", advisory, pending(overview.extraction_lag.as_ref().map_or(0, |lag| lag.pending_advisories))) }
                { summary_card("Verdicts", verdict, verdict_progress) }
            </Grid>
        </section>
    }
}

fn no_activity() -> Html {
    html! { <EmptyState title="No activity to show" icon={Icon::InfoCircle} /> }
}

/// What is being done with an SBOM, for how long, and how far it is, measured against the
/// server's clock.
fn current_document(action: &str, current: &CurrentSbom, checked_at: OffsetDateTime) -> Html {
    let id = current.sbom_id.to_string();
    let name = current.name.clone().unwrap_or_else(|| id.clone());
    let elapsed = checked_at - current.started_at;
    html! {
        <>
            <StackItem>
                { format!("{action} ") }
                <Link<AppRoute> to={AppRoute::Correlation { id }}>{ name }</Link<AppRoute>>
                { format!(", started {} ago", approximate(elapsed)) }
            </StackItem>
            if let Some(progress) = current.progress.filter(|p| p.total > 0) {
                <StackItem>
                    <Progress
                        value={progress.done as f64 / progress.total as f64}
                        description={remaining(progress, elapsed)}
                        value_text={format!("{} of {}", Number(progress.done), Number(progress.total))}
                        size={ProgressSize::Small}
                    />
                </StackItem>
            }
        </>
    }
}

/// The remaining time of a piece of work, extrapolated from its rate so far.
fn remaining(progress: WorkProgress, elapsed: Duration) -> String {
    if progress.done == 0 {
        return "Estimating remaining time…".to_string();
    }
    let left = progress.total.saturating_sub(progress.done) as f64 / progress.done as f64;
    format!("{} remaining", approximate(elapsed * left))
}

/// "Oldest pending: <timestamp>", or nothing when caught up.
fn oldest(label: &str, at: Option<&OffsetDateTime>) -> Html {
    match at {
        Some(at) => html! { <StackItem>{ label }{ ": " }{ timestamp(at) }</StackItem> },
        None => Html::default(),
    }
}

/// SBOM extraction: freshness against matching settings and the refresh job.
fn sbom_details(overview: &FreshnessOverview, job: Option<&RefreshJob>) -> Html {
    let Some(job) = job.filter(|job| is_active(job)) else {
        return if overview.needs_refresh > 0 && job.is_some_and(|job| job.failed > 0) {
            html!(<p>{ "Waiting to retry failed documents." }</p>)
        } else {
            no_activity()
        };
    };
    // The overall progress is shown in the summary card.
    html! {
        <Stack>
            <StackItem>{ eta(job, overview.checked_at) }</StackItem>
            { for job.current.iter().map(|current| current_document("Refreshing", current, overview.checked_at)) }
        </Stack>
    }
}

/// How long the rate of a queue is measured over.
const RATE_WINDOW: Duration = Duration::minutes(5);
/// How long the rate of a queue must be measured for, to be meaningful.
const RATE_MINIMUM: Duration = Duration::seconds(30);

/// The number of pending items of a queue over time.
type PendingSamples = Vec<(OffsetDateTime, u64)>;

/// The samples of the queues whose progress is only known from their size.
#[derive(Default)]
struct Queues {
    advisories: PendingSamples,
    verdicts: PendingSamples,
}

/// The net rates of [`Queues`], see [`queue_rate`].
#[derive(Clone, Copy, Default, PartialEq)]
struct Rates {
    advisories: Option<f64>,
    verdicts: Option<f64>,
}

/// Add a sample, dropping the ones outside of the window.
fn add_sample(samples: &mut PendingSamples, at: OffsetDateTime, pending: u64) {
    samples.retain(|(sampled, _)| at - *sampled <= RATE_WINDOW);
    samples.push((at, pending));
}

/// Net decrease in pending items per minute. Queue growth is a negative rate;
/// completions cannot be inferred from queue size while new work arrives.
fn queue_rate(samples: &[(OffsetDateTime, u64)]) -> Option<f64> {
    let (first, last) = (samples.first()?.0, samples.last()?.0);
    let span = last - first;
    if span < RATE_MINIMUM {
        return None;
    }
    let decrease = samples.first()?.1 as f64 - samples.last()?.1 as f64;
    Some(decrease / span.as_seconds_f64() * 60.0)
}

/// Queue growth or shrinkage, and how long draining it would take at the net rate.
fn rate_text(rate: Option<f64>, pending: u64) -> Option<String> {
    if pending == 0 {
        return None;
    }
    Some(match rate {
        None => "Measuring queue growth…".to_string(),
        Some(rate) if rate < 0.0 => format!(
            "Queue growing by about {} per minute; new work is arriving faster than it completes",
            Number((-rate).round() as u64)
        ),
        Some(0.0) => "Queue size unchanged; new arrivals may offset completed work".to_string(),
        Some(rate) => format!(
            "Queue shrinking by about {} per minute, {} remaining at this rate",
            Number(rate.round() as u64),
            approximate(Duration::seconds_f64(pending as f64 / rate * 60.0))
        ),
    })
}

/// Advisory extraction: the ingestion queue matching new advisories against SBOMs.
fn advisory_details(
    lag: Option<&ExtractionLag>,
    rate: Option<f64>,
    checked_at: OffsetDateTime,
) -> Html {
    let Some(lag) = lag else {
        return no_activity();
    };
    if lag.pending_advisories == 0 && lag.current.is_empty() {
        return no_activity();
    }
    html! {
        <Stack gutter=true>
            <StackItem>
                <Stack>
                    if let Some(text) = rate_text(rate, lag.pending_advisories) {
                        <StackItem>{ text }</StackItem>
                    }
                    { for lag.current.iter().map(|current| html! {
                        <StackItem>
                            { format!(
                                "Extracting {}, started {} ago",
                                current.identifier,
                                approximate(checked_at - current.started_at)
                            ) }
                        </StackItem>
                    }) }
                </Stack>
            </StackItem>
            { oldest("Oldest pending change", lag.oldest_pending_at.as_ref()) }
            if lag.failed > 0 {
                <StackItem>{ format!("{} waiting for retry; see server logs.", Number(lag.failed)) }</StackItem>
            }
        </Stack>
    }
}

/// Verdict computation: snapshots resolved from the extracted evidence.
fn verdict_details(lag: &VerdictLag, rate: Option<f64>, checked_at: OffsetDateTime) -> Html {
    if lag.current.is_empty() && lag.oldest_pending_at.is_none() && lag.failed == 0 {
        return no_activity();
    }
    html! {
        <Stack gutter=true>
            <StackItem>
                <Stack>
                    if let Some(text) = rate_text(rate, lag.pending) {
                        <StackItem>{ text }</StackItem>
                    }
                    { for lag.current.iter().map(|current| current_document("Computing the verdicts of", current, checked_at)) }
                </Stack>
            </StackItem>
            { oldest("Oldest outstanding work", lag.oldest_pending_at.as_ref()) }
            if lag.failed > 0 {
                <StackItem>{ format!("{} waiting for retry; see server logs.", Number(lag.failed)) }</StackItem>
            }
        </Stack>
    }
}

#[derive(PartialEq, Properties)]
struct ProcessingControlsProps {
    generation: u64,
    on_change: Callback<()>,
}

#[function_component(ProcessingControls)]
fn processing_controls(props: &ProcessingControlsProps) -> Html {
    #[allow(clippy::expect_used)]
    let backdrop = use_backdrop().expect("ProcessingControls requires BackdropViewer");
    let enabled = use_state_eq(|| None::<bool>);
    let load_error = use_state_eq(|| None::<String>);
    let update_error = use_state_eq(|| None::<String>);
    let saving = use_state_eq(|| false);
    let unsupported = use_mut_ref(|| false);
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    {
        let (enabled, load_error) = (enabled.clone(), load_error.clone());
        use_effect_with(
            (props.generation, token.clone(), *saving),
            move |(_, token, saving)| {
                let cancelled = Rc::new(Cell::new(false));
                if !saving && !*unsupported.borrow() {
                    let (token, cancelled) = (token.clone(), cancelled.clone());
                    spawn_local(async move {
                        let result = api::fetch_correlation_processing(token.as_deref()).await;
                        if cancelled.get() {
                            return;
                        }
                        match result {
                            Ok(setting) => {
                                enabled.set(Some(setting.enabled));
                                load_error.set(None);
                            }
                            Err(api::ApiError::Http { status: 404, .. }) => {
                                *unsupported.borrow_mut() = true;
                                enabled.set(None);
                                load_error.set(None);
                            }
                            Err(api::ApiError::Http { status: 403, .. }) => {
                                enabled.set(None);
                                load_error.set(None);
                            }
                            Err(err) => load_error.set(Some(err.to_string())),
                        }
                    });
                }
                move || cancelled.set(true)
            },
        );
    }

    let Some(current) = *enabled else {
        return html! {
            if let Some(err) = &*load_error {
                <StackItem>
                    <Alert title="Could not read the background processing setting" r#type={AlertType::Warning} inline=true>
                        <p>{err}</p>
                    </Alert>
                </StackItem>
            }
        };
    };
    let (status, action, title, description) = if current {
        (
            "Enabled",
            "Pause processing",
            "Pause correlation processing?",
            "Work already in progress will finish. New background work will wait until processing resumes.",
        )
    } else {
        (
            "Paused",
            "Resume processing",
            "Resume correlation processing?",
            "Resuming schedules a full SBOM refresh to pick up changes made while processing was paused.",
        )
    };
    let on_confirm = {
        let (enabled, saving, update_error) =
            (enabled.clone(), saving.clone(), update_error.clone());
        let on_change = props.on_change.clone();
        Callback::from(move |()| {
            let (enabled, saving, update_error) =
                (enabled.clone(), saving.clone(), update_error.clone());
            let (token, on_change) = (token.clone(), on_change.clone());
            saving.set(true);
            update_error.set(None);
            spawn_local(async move {
                match api::set_correlation_processing(!current, token.as_deref()).await {
                    Ok(setting) => {
                        enabled.set(Some(setting.enabled));
                        on_change.emit(());
                    }
                    Err(api::ApiError::Http { status: 409, .. }) => update_error.set(Some(
                        "Workers are still finishing in-flight work. Try resuming again shortly."
                            .to_string(),
                    )),
                    Err(api::ApiError::Http { status: 403, .. }) => update_error.set(Some(
                        "You do not have permission to change background correlation processing."
                            .to_string(),
                    )),
                    Err(err) => update_error.set(Some(err.to_string())),
                }
                saving.set(false);
            });
        })
    };
    let onclick = Callback::from(move |_: MouseEvent| {
        backdrop.open(Backdrop::new(html! {
            <Bullseye plain=true>
                <ConfirmDialog {title} confirm={action} on_confirm={on_confirm.clone()}>
                    <p>{ description }</p>
                </ConfirmDialog>
            </Bullseye>
        }));
    });

    html! {
        <StackItem><Card size={CardSize::Compact}>
            <CardTitle>{ "Background processing" }</CardTitle>
            <CardBody>
                <Stack gutter=true>
                    <StackItem>
                        <Flex modifiers={[FlexModifier::Align(Alignment::Center), FlexModifier::Justify(Justify::SpaceBetween)]}>
                            <FlexItem>
                                <span aria-live="polite">
                                    <Label label={status} color={if current { Color::Green } else { Color::Orange }} />
                                    if !current {
                                        { " New correlation work waits until processing resumes." }
                                    }
                                </span>
                            </FlexItem>
                            <FlexItem>
                                <Button variant={ButtonVariant::Secondary} disabled={*saving || load_error.is_some()} {onclick}>
                                    { if *saving { "Saving…" } else { action } }
                                </Button>
                            </FlexItem>
                        </Flex>
                    </StackItem>
                    if let Some(err) = &*load_error {
                        <StackItem>
                            <Alert title="Could not read the background processing setting" r#type={AlertType::Warning} inline=true>
                                <p>{err}</p>
                            </Alert>
                        </StackItem>
                    }
                    if let Some(err) = &*update_error {
                        <StackItem>
                            <Alert title="Could not change background processing" r#type={AlertType::Danger} inline=true>
                                <p>{err}</p>
                            </Alert>
                        </StackItem>
                    }
                </Stack>
            </CardBody>
        </Card></StackItem>
    }
}

#[function_component(FreshnessPage)]
pub fn freshness_page() -> Html {
    let tab = use_state_eq(|| StatusTab::SbomExtraction);
    let view = use_state(|| None::<View>);
    let error = use_state(|| None::<String>);
    let generation = use_state(|| 0u64);
    let in_flight = use_mut_ref(|| 0usize);
    // The last loaded view, readable by the request without re-running the effect.
    let last = use_mut_ref(|| None::<View>);
    let samples = use_mut_ref(Queues::default);
    let rate = use_state(Rates::default);
    let total = view.as_ref().and_then(|v| v.total);
    let pagination = use_stored_pagination("correlation-status", total);
    let failure_page = use_state(|| 0usize);
    let latest_token = use_latest_access_token();
    let token = latest_token.as_ref().and_then(|t| t.access_token());

    {
        let generation = generation.clone();
        let in_flight = in_flight.clone();
        use_effect_with((), move |_| {
            let timer = gloo_timers::callback::Interval::new(5000, move || {
                if !gloo_utils::document().hidden() && *in_flight.borrow() == 0 {
                    generation.set(js_sys::Date::now() as u64);
                }
            });
            move || drop(timer)
        });
    }

    {
        let view = view.clone();
        let error = error.clone();
        let token = token.clone();
        let in_flight = in_flight.clone();
        let last = last.clone();
        let samples = samples.clone();
        let rate = rate.clone();
        use_effect_with(
            (
                *generation,
                pagination.control,
                *failure_page,
                token.clone(),
            ),
            move |(_, control, failure_page, _)| {
                let cancelled = Rc::new(Cell::new(false));
                let pending = cancelled.clone();
                *in_flight.borrow_mut() += 1;
                let (control, failure_page) = (*control, *failure_page);
                spawn_local(async move {
                    let previous = last.borrow().clone();
                    let loaded = async {
                        let FreshnessOverviewResponse {
                            overview,
                            verdicts_current,
                        } = api::fetch_freshness(token.as_deref()).await?;
                        let (offset, limit) = (control.page * control.per_page, control.per_page);
                        let loaded = Loaded::new(&overview, offset, limit, failure_page);
                        let (documents, total) = match &previous {
                            Some(view) if view.loaded.documents == loaded.documents => {
                                (view.documents.clone(), view.total)
                            }
                            _ => {
                                let docs =
                                    api::fetch_freshness_documents(offset, limit, token.as_deref())
                                        .await?;
                                (docs.items, docs.total.map(|t| t as usize))
                            }
                        };
                        let failures = match (&previous, loaded.failures) {
                            (Some(view), Some(_)) if view.loaded.failures == loaded.failures => {
                                view.failures.clone()
                            }
                            (_, Some((job, _, page))) => Some(
                                api::fetch_refresh_job(job, page * 20, 20, token.as_deref())
                                    .await?,
                            ),
                            (_, None) => None,
                        };
                        Ok::<_, api::ApiError>(View {
                            overview,
                            verdicts_current,
                            documents,
                            total,
                            failures,
                            loaded,
                        })
                    }
                    .await;
                    *in_flight.borrow_mut() -= 1;
                    if !pending.get() {
                        match loaded {
                            Ok(data) => {
                                let mut samples = samples.borrow_mut();
                                let at = data.overview.checked_at;
                                let mut rates = Rates::default();
                                if let Some(lag) = &data.overview.extraction_lag {
                                    add_sample(&mut samples.advisories, at, lag.pending_advisories);
                                    rates.advisories = queue_rate(&samples.advisories);
                                }
                                let pending = data.overview.verdict_lag.pending;
                                add_sample(&mut samples.verdicts, at, pending);
                                rates.verdicts = queue_rate(&samples.verdicts);
                                rate.set(rates);
                                *last.borrow_mut() = Some(data.clone());
                                view.set(Some(data));
                                error.set(None);
                            }
                            Err(err) => error.set(Some(err.to_string())),
                        }
                    }
                });
                move || cancelled.set(true)
            },
        );
    }

    let onselect = {
        let tab = tab.clone();
        Callback::from(move |selected| tab.set(selected))
    };
    let on_processing_change = {
        let generation = generation.clone();
        Callback::from(move |()| generation.set(js_sys::Date::now() as u64))
    };

    let checked = match &*view {
        Some(data) => html! { <>{ "Checked " }{ timestamp(&data.overview.checked_at) }</> },
        None => Html::default(),
    };

    html! {
        <PageSection>
            <Stack gutter=true>
            <StackItem>
                <Flex modifiers={[FlexModifier::Align(Alignment::Center), FlexModifier::Justify(Justify::SpaceBetween)]}>
                    <FlexItem><Title level={Level::H1}>{ "Correlation status" }</Title></FlexItem>
                    <FlexItem>{ checked }</FlexItem>
                </Flex>
                <p>{ "Results show the latest completed computation." }</p>
            </StackItem>
            <ProcessingControls generation={*generation} on_change={on_processing_change} />
            if let Some(err) = &*error {
                <StackItem>
                    <Alert title="Could not update correlation status" r#type={AlertType::Danger} inline=true><p>{err}</p><p>{"Previously loaded data is retained."}</p></Alert>
                </StackItem>
            }
            if let Some(data) = &*view {
                <StackItem>{ summary(&data.overview, data.verdicts_current) }</StackItem>
                <StackItem>
                    <Tabs<StatusTab> selected={*tab} {onselect}>
                        <Tab<StatusTab> index={StatusTab::SbomExtraction} title={tab_title("SBOM extraction", Some(data.overview.needs_refresh))}>
                            if *tab == StatusTab::SbomExtraction {
                                <div class="pf-v6-u-pt-md">
                                    <Stack gutter=true>
                                        <StackItem>{ sbom_details(&data.overview, data.overview.latest_job.as_ref()) }</StackItem>
                                        if let Some(details) = data.failures.as_ref().filter(|details| details.failure_total > 0) {
                                            <StackItem>{ refresh_failures(details, &failure_page) }</StackItem>
                                        }
                                    </Stack>
                                </div>
                            }
                        </Tab<StatusTab>>
                        <Tab<StatusTab> index={StatusTab::AdvisoryExtraction}
                            title={tab_title("Advisory extraction", data.overview.extraction_lag.as_ref().map(|lag| lag.pending_advisories))}>
                            if *tab == StatusTab::AdvisoryExtraction {
                                <div class="pf-v6-u-pt-md">
                                    { advisory_details(data.overview.extraction_lag.as_ref(), rate.advisories, data.overview.checked_at) }
                                </div>
                            }
                        </Tab<StatusTab>>
                        <Tab<StatusTab> index={StatusTab::Verdicts} title={tab_title("Verdicts", Some(data.overview.verdict_lag.pending))}>
                            if *tab == StatusTab::Verdicts {
                                <div class="pf-v6-u-pt-md">
                                    { verdict_details(&data.overview.verdict_lag, rate.verdicts, data.overview.checked_at) }
                                </div>
                            }
                        </Tab<StatusTab>>
                        <Tab<StatusTab> index={StatusTab::PendingDocuments} title={tab_title("Pending documents", Some(data.overview.needs_refresh))}>
                            if *tab == StatusTab::PendingDocuments {
                                <div class="pf-v6-u-pt-md">
                                    { pending_documents(&data.documents, pagination, total) }
                                </div>
                            }
                        </Tab<StatusTab>>
                    </Tabs<StatusTab>>
                </StackItem>
            } else if error.is_none() { <StackItem><Spinner /></StackItem> }
            </Stack>
        </PageSection>
    }
}

fn refresh_failures(details: &RefreshJobDetails, page: &UseStateHandle<usize>) -> Html {
    let previous = {
        let page = page.clone();
        Callback::from(move |_: MouseEvent| page.set(page.saturating_sub(1)))
    };
    let next = {
        let page = page.clone();
        Callback::from(move |_: MouseEvent| page.set(*page + 1))
    };

    html! {
        <Alert title={format!("{} documents could not be refreshed", Number(details.failure_total))} r#type={AlertType::Warning} inline=true>
            <p>{ "Their previous results remain available. Failed documents are retried automatically." }</p>
            <ExpandableSection toggle_text_hidden="Show failures" toggle_text_expanded="Hide failures">
                <ul>{ for details.failures.iter().map(|failure| html! {
                    <li>
                        <Link<AppRoute> to={AppRoute::Correlation { id: failure.sbom_id.to_string() }}>
                            { failure.sbom_id.to_string() }
                        </Link<AppRoute>>
                        { format!(": {}", failure.error) }
                    </li>
                }) }</ul>
                if details.failure_total > 20 {
                    <Flex>
                        <FlexItem><Button variant={ButtonVariant::Secondary} disabled={**page == 0} onclick={previous}>{ "Previous failures" }</Button></FlexItem>
                        <FlexItem><Button variant={ButtonVariant::Secondary} disabled={((**page + 1) * 20) as u64 >= details.failure_total} onclick={next}>{ "Next failures" }</Button></FlexItem>
                    </Flex>
                }
            </ExpandableSection>
        </Alert>
    }
}

fn pending_documents(
    documents: &[FreshnessDocument],
    pagination: UsePagination,
    total: Option<usize>,
) -> Html {
    let header = html_nested! {
        <TableHeader<Column>>
            <TableColumn<Column> label="SBOM" index={Column::Sbom} />
            <TableColumn<Column> label="Packages" index={Column::Packages} />
            <TableColumn<Column> label="Status" index={Column::Status} />
            <TableColumn<Column> label="Last successful refresh" index={Column::LastRefresh} />
        </TableHeader<Column>>
    };

    html! {
        <>
            <Toolbar>
                <ToolbarContent>
                    <ToolbarItem r#type={ToolbarItemType::Pagination}>
                        <SimplePagination pagination={pagination.clone()} {total} />
                    </ToolbarItem>
                </ToolbarContent>
            </Toolbar>
            <ComposableTable class="trustify-numeric-2">
                { header }
                <TableBody>
                    if documents.is_empty() {
                        <TableRow>
                            <TableData colspan={4}>
                                <Bullseye>
                                    <EmptyState title="All documents are current" icon={Icon::CheckCircle} size={Size::Large}>
                                        { "No SBOMs need to be refreshed against the current matching settings." }
                                    </EmptyState>
                                </Bullseye>
                            </TableData>
                        </TableRow>
                    }
                    { for documents.iter().map(|doc| html! {
                        <TableRow key={doc.sbom_id.to_string()}>
                            <TableData data_label="SBOM">
                                <Link<AppRoute> to={AppRoute::Correlation { id: doc.sbom_id.to_string() }}>{ &doc.name }</Link<AppRoute>>
                            </TableData>
                            <TableData data_label="Packages">{ Number(doc.packages) }</TableData>
                            <TableData data_label="Status">{ freshness_badge(&doc.freshness) }</TableData>
                            <TableData data_label="Last successful refresh">
                                { doc.freshness.completed_at.as_ref().map(timestamp).unwrap_or_else(|| html!("Never")) }
                            </TableData>
                        </TableRow>
                    }) }
                </TableBody>
            </ComposableTable>
            <SimplePagination {pagination} {total} position={PaginationPosition::Bottom} />
        </>
    }
}

#[cfg(test)]
mod test {
    use super::{PendingSamples, add_sample, approximate, queue_rate, rate_text};
    use time::{Duration, OffsetDateTime};

    #[test]
    fn queue_rates() {
        let start = OffsetDateTime::UNIX_EPOCH;
        let mut samples = PendingSamples::new();
        add_sample(&mut samples, start, 1000);
        assert_eq!(queue_rate(&samples), None);

        // New arrivals outweigh completed extractions, even with decreases between polls.
        add_sample(&mut samples, start + Duration::seconds(30), 990);
        add_sample(&mut samples, start + Duration::seconds(60), 1500);
        add_sample(&mut samples, start + Duration::seconds(120), 1480);
        assert_eq!(queue_rate(&samples), Some(-240.0));

        // old samples drop out of the window
        add_sample(&mut samples, start + Duration::minutes(10), 1480);
        add_sample(&mut samples, start + Duration::minutes(11), 1480);
        assert_eq!(samples.len(), 2);
        assert_eq!(queue_rate(&samples), Some(0.0));

        add_sample(&mut samples, start + Duration::minutes(12), 1360);
        assert_eq!(queue_rate(&samples), Some(60.0));
    }

    #[test]
    fn rate_texts() {
        assert_eq!(rate_text(Some(15.0), 0), None);
        assert_eq!(
            rate_text(None, 5).as_deref(),
            Some("Measuring queue growth…")
        );
        assert_eq!(
            rate_text(Some(0.0), 5).as_deref(),
            Some("Queue size unchanged; new arrivals may offset completed work")
        );
        assert_eq!(
            rate_text(Some(-20.0), 5).as_deref(),
            Some(
                "Queue growing by about 20 per minute; new work is arriving faster than it completes"
            )
        );
        assert!(rate_text(Some(15.0), 1800).is_some_and(|text| {
            text.ends_with("per minute, about 2 h 0 min remaining at this rate")
        }));
    }

    #[test]
    fn approximate_durations() {
        assert_eq!(
            [
                Duration::seconds(-5),
                Duration::seconds(59),
                Duration::minutes(42),
                Duration::minutes(135),
                Duration::hours(50),
            ]
            .map(approximate),
            [
                "less than a minute",
                "less than a minute",
                "about 42 min",
                "about 2 h 15 min",
                "about 2 d 2 h",
            ]
        );
    }
}
