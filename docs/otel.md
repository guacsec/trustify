# OpenTelemetry

[OpenTelemetry](https://opentelemetry.io/) (OTEL) is an observability framework for collecting, generating,
and exporting telemetry data (traces, metrics, and logs, aka [signals](https://opentelemetry.io/docs/concepts/signals/))
to improve system monitoring and performance. It is a [CNCF project](https://www.cncf.io/projects/opentelemetry/),
ensuring vendor-neutral and standardized observability solutions for cloud-native applications.

[Grafana Tempo](https://grafana.com/oss/tempo/) (Tempo) and [Prometheus](https://prometheus.io/) are also CNCF projects for observability.
Grafana Tempo focuses on distributed tracing, while Prometheus handles metrics and monitoring.

The OpenTelemetry Collector (aka OTELCOL or OTEL collector) is a vendor-neutral service for
processing and exporting telemetry data, that also acts as a facade for both Tempo and Prometheus,
enabling a clear separation of roles: developers focus on instrumenting applications and sending data to the Collector,
while DevOps manage its configuration, deployment, and backend integration.

> [What is Observability?](https://www.brendangregg.com/blog/2021-05-23/what-is-observability.html)

> Observability: The ability to observe. [Source](https://www.brendangregg.com/blog/2021-05-23/what-is-observability.html)

We are focusing on the signals: **traces** and **metrics**.

## Enabling Traces

* Clone Trustify
* Open a terminal and run the command below to start OTEL Collector, Tempo, Prometheus, and Grafana:

```shell
podman compose -f etc/deploy/compose/compose.yaml -f etc/deploy/compose/compose-otel.yaml up
```

* Open a new terminal and start Trustify with traces and metrics enabled:

```shell
RUST_LOG=info OTEL_TRACES_SAMPLER_ARG=1 cargo run --bin trustd api --devmode --db-password trustify --auth-disabled --tracing enabled --metrics enabled
```

>[!NOTE]
> You can select `traces` or `metrics` individually, or both, as shown in the command above.
> When using `metrics` only, the extra environment variables `RUST_LOG=info` and `OTEL_TRACES_SAMPLER_ARG=1` are not required.

* To enable traces for the importer, use the command below:

```shell
RUST_LOG=info OTEL_TRACES_SAMPLER_ARG=1 cargo run --bin trustd importer --db-port 5432 --tracing enabled
```

Access Trustify at [localhost:8080](http://localhost:8080) to generate traces and metrics.

You can visualize traces and metrics using [Grafana](http://localhost:3000/). The default username and password are both `admin`.

We still have access to the [Prometheus expression browser](http://localhost:9090).

To view Trustify's metrics in the Prometheus expression browser, use the following PromQL query: `{job="trustify"}`, then click the Execute button.

### Correlation throughput

The correlation workers count the items they process in the `correlation_processed` counter, with these attributes:

| Attribute | Values                                                                                                                         |
|-----------|--------------------------------------------------------------------------------------------------------------------------------|
| `type`    | `sbom` (SBOMs extracted by refresh jobs), `advisory` (advisory changes extracted), `verdict` (SBOMs whose verdicts were computed) |
| `outcome` | `success`, `failure` (failed items are retried, and counted for each attempt)                                                  |

Each instance running a correlation worker (`trustd api` or `trustd worker`) reports its own counts. For the throughput
per minute of all instances, by type, use:

```promql
sum by (type) (rate(correlation_processed_total{outcome="success"}[5m])) * 60
```

## Choosing the OTLP protocol

Trustify exports over OTLP/gRPC by default, to `OTEL_EXPORTER_OTLP_ENDPOINT` (default `http://localhost:4317`).

To export over OTLP/HTTP instead, set the standard protocol variable. The local compose stack above receives
OTLP/HTTP on port 4318, which is also the default endpoint for HTTP:

```shell
OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf \
  cargo run --bin trustd api --devmode --db-password trustify --auth-disabled --tracing enabled --metrics enabled
```

With HTTP, the exporter appends `/v1/traces` and `/v1/metrics` to `OTEL_EXPORTER_OTLP_ENDPOINT`
(default `http://localhost:4318`). The per-signal variables `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` and
`OTEL_EXPORTER_OTLP_METRICS_PROTOCOL` override the protocol for one signal, e.g. to send metrics over HTTP and traces
over gRPC.

## Diagrams

The diagrams below reflect the **current state** of both Trustify and the [Trustify Helm Charts](https://github.com/trustification/trustify-helm-charts).

### Scenarios

#### Development

> Based on **etc/telemetry/compose.yaml**

```mermaid
graph TD
  Trustify-.->|Sends traces to|OTELCOL
  Trustify-.->|Sends metrics to|OTELCOL
  User-.->|Views traces|Grafana
  User-.->|Views metrics|Prometheus

  subgraph compose[compose.yaml]
    OTELCOL-.->|Exports traces to|Tempo
    OTELCOL-.->|Exports metrics to|Prometheus
    Grafana[Grafana]
  end

  style Trustify fill:#91AEBF,color:#000000
  style Prometheus fill:#E6522C,color:#FFFFFF
  style OTELCOL fill:#FFC107,color:#000000
  style Tempo fill:#FF671D,color:#000000
  style Grafana fill:#FF671D,color:#000000
```

##### Zoom in Trustify

```mermaid
graph TD
  subgraph otelcol[OpenTelemetry Collector]
    OTELCOL
  end
  subgraph trusty[Trustify]
    opentelemetry-instrumentation-actix-web-->|Tracks metrics and traces for|actix-web
    opentelemetry-instrumentation-actix-web-->|Uses|opentelemetry
    opentelemetry-->|Custom metrics|opentelemetry
    opentelemetry-otlp-.->|OTLP over gRPC|OTELCOL
    opentelemetry-otlp-->|Requires via grpc-tonic|tokio
    opentelemetry-sdk-->|Implements|opentelemetry
    opentelemetry-sdk-->|Uses metrics and traces exporters from|opentelemetry-otlp
    tracing-opentelemetry-->|Uses the tracer from|opentelemetry-sdk
    tracing-subscriber-->|Subscribes to|tracing
    tracing-subscriber-->|Uses|tracing-opentelemetry
  end

  style opentelemetry-instrumentation-actix-web fill:#FFC107,color:#000000
  style opentelemetry fill:#FFC107,color:#000000
  style opentelemetry-otlp fill:#FFC107,color:#000000
  style opentelemetry-sdk fill:#FFC107,color:#000000
  style OTELCOL fill:#FFC107,color:#000000
  style actix-web fill:#DEA584,color:#000000
  style tracing fill:#DEA584,color:#000000
  style tracing-opentelemetry fill:#DEA584,color:#000000
  style tracing-subscriber fill:#DEA584,color:#000000
  style tokio fill:#DEA584,color:#000000
```

##### Zoom in compose.yaml

```mermaid
graph TD
  subgraph compose[compose.yaml]
    subgraph oc[OTELCOL]
      receiver[/"OTLP Receiver<br/>listening on gRPC<br/>0.0.0.0:4317"/]
      processor(Processor)-->|Filters functions with duration < 1ms|processor
      otlp-exporter[/"OTLP Exporter"/]
      receiver-->processor
      processor-->otlp-exporter
    end
    otlp-exporter-.->|Exports to|tempo-receiver
    otlp-exporter-.->|Exports to|pr-receiver
    subgraph gt[Tempo]
      tempo-->|Uses custom config from|config-tempo.yaml
      tempo-receiver[/"OTLP Receiver<br/>listening on gRPC<br/>0.0.0.0:5001"/]
      tempo-receiver-->tempo
      db[(Local file storage)]
      tempo-api[/"HTTP API<br/>listening on<br/>localhost:3200"/]
      tempo-->db
      db-->tempo-api
    end
    subgraph pr[Prometheus]
      pr-receiver[/"OTLP Receiver<br/>listening on HTTP<br/>localhost:9090/api/v1/otlp"/]
      pr-receiver-->prometheus
      tsdb[(Prometheus TSDB)]
      prom-ui[/"Prometheus HTTP<br/>listening on<br/>localhost:9090"/]
      prometheus-->tsdb
      tsdb-->prom-ui
    end
    subgraph g[Grafana]
      ui[/"Grafana HTTP<br/>listening on<br/>localhost:3000"/]
    end
    ui-.->|Serves as a viewer for|tempo
  end
  style oc fill:#FFC107,color:#000000
  style g fill:#FF671D,color:#FFFFFF
  style gt fill:#FF671D,color:#FFFFFF
  style pr fill:#E6522C,color:#FFFFFF
```


#### Deployment with Helm charts (Minikube as example)

```mermaid
graph TD
  subgraph compose[ ]
    subgraph trustify[Helm charts Trustify]
      Trustify
    end
    Trustify-.->|Sends traces to|receiver
    Trustify-.->|Sends metrics to|receiver

    subgraph infra[Helm charts Infrastructure]
      subgraph oc[OTELCOL]
        receiver[/"OTLP Receiver<br/>listening on<br/>infrastructure-otelcol:4317"/]
        otlp-exporter[/"OTLP Exporter"/]
        otlphttp-exporter[/"OTLP/HTTP Exporter"/]
        receiver-->processor
        processor-->otlp-exporter
        processor-->otlphttp-exporter
      end
      otlp-exporter-.->|Exports to|collector
      otlphttp-exporter-.->|Exports to|prom-receiver
      subgraph pr[Prometheus]
        prom-receiver[/"OTLP Receiver<br/>listening on<br/>infrastructure-prometheus-server:9090/api/v1/otlp"/]
        db[(Prometheus TSDB)]
        prom-ui[/"Prometheus HTTP<br/>listening on<br/>prometheus.nip.io"/]
        prom-receiver-->db
        db-->prom-ui
      end
    subgraph ja[Jaeger]
      collector[/"Jaeger Collector<br/>listening on<br/>infrastructure-jaeger-collector:4317"/]
      ram[(in-memory)]
      ui[/"Jaeger HTTP<br/>listening on<br/>jaeger.nip.io"/]
      collector-->ram
      ram-->ui
    end
    end
  end
  style pr fill:#E6522C,color:#FFFFFF
  style oc fill:#FFC107,color:#000000
  style ja fill:#17B8BE,color:#000000
  style Trustify fill:#91AEBF,color:#000000
```

