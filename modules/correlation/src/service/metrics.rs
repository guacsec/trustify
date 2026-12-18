//! OpenTelemetry metrics of the correlation workers.
use opentelemetry::{KeyValue, global, metrics::Counter};
use std::sync::LazyLock;

/// Created with the first processed item, after the meter provider was set up.
static PROCESSED: LazyLock<Counter<u64>> = LazyLock::new(|| {
    global::meter("CorrelationService")
        .u64_counter("correlation_processed")
        .with_description("Items processed by the correlation workers, by type and outcome")
        .build()
});

/// The type of work a correlation worker processes, one item at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WorkType {
    /// An SBOM extracted by a refresh job.
    Sbom,
    /// An advisory change of the extraction queue.
    Advisory,
    /// An SBOM whose verdicts were computed.
    Verdict,
}

impl WorkType {
    /// The value of the `type` attribute.
    fn as_str(self) -> &'static str {
        match self {
            Self::Sbom => "sbom",
            Self::Advisory => "advisory",
            Self::Verdict => "verdict",
        }
    }
}

/// Count a processed item. Call it once the outcome is committed, so rolled back work, which is
/// processed again, isn't counted.
pub(super) fn record_processed(work: WorkType, succeeded: bool) {
    let outcome = if succeeded { "success" } else { "failure" };
    PROCESSED.add(
        1,
        &[
            KeyValue::new("type", work.as_str()),
            KeyValue::new("outcome", outcome),
        ],
    );
}
