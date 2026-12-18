# Trustify Locust performance tests
#
# Usage:
#   make help                    Show available targets
#   make test                    Run the daily dashboard endpoint set
#   make test-v2                 Run all v2 tests
#   make test-v3                 Run all v3 endpoint groups
#   make test-readonly           Run only read-only v3 tests
#   make test HOST=my-host:8080  Override target host
#   make report                  Regenerate the custom dashboard from saved CSVs
#
# Use a separate REPORT_DIR per host or workload (default: reports/dashboard).
#
# All TOOLS_PERF_* env vars are forwarded automatically.

.PHONY: help reports report test test-daily test-v2 test-v3 test-all test-readonly \
        test-slow test-correlation test-website ui compare compare-detail \
        compare-csv clean

# -- Defaults (override on command line or via env) -------------------------

HOST          ?= http://localhost:8080
USERS         ?= 10
SPAWN_RATE    ?= 2
DURATION      ?= 5m
SCENARIO_FILE ?=
ifeq ($(strip $(SCENARIO_FILE)),)
SCENARIO_FILE := $(if $(TOOLS_PERF_SCENARIO_FILE),$(TOOLS_PERF_SCENARIO_FILE),etc/scenarios/main/full-20260317T023702Z.json5)
endif
REPORT_DIR     ?= reports/dashboard
REPORT_TITLE   ?= Trustify Locust performance tests
REPORT_TARGET  ?= $(HOST)

ifeq ($(strip $(REPORT_DIR)),)
$(error REPORT_DIR must not be empty)
endif

# -- Internal ---------------------------------------------------------------

LOCUST    := uv run locust
TIMESTAMP := $(shell date +%Y%m%dT%H%M%S)

# run_prefix(target) -- generates the base path for report outputs:
#   reports/dashboard/v3-readonly_u10_5m_20260729T143022
# Locust appends _stats.csv / _stats_history.csv / _failures.csv /
# _exceptions.csv for --csv. The custom reporter builds HTML from these CSVs.
run_prefix = $(REPORT_DIR)/$(1)_u$(USERS)_$(DURATION)_$(TIMESTAMP)

# BASE is constructed per-target using $(call run_prefix,<target>)
define BASE
--host "$(HOST)" -u $(USERS) -r $(SPAWN_RATE) -t $(DURATION) \
--headless --csv-full-history --csv="$(call run_prefix,$(1))"
endef

REPORT_CMD = uv run python locust_report.py index "$(REPORT_DIR)" -o "$(REPORT_DIR)" --flat --prune \
            --title "$(REPORT_TITLE)" --target "$(REPORT_TARGET)"

define RUN_AND_REPORT
interrupted=0; locust_status=0; \
trap 'interrupted=1' INT TERM; \
$(LOCUST) $(1) || locust_status=$$?; \
trap - INT TERM; \
$(REPORT_CMD); report_status=$$?; \
if [ "$$interrupted" -ne 0 ]; then exit 130; fi; \
if [ "$$locust_status" -ne 0 ]; then exit "$$locust_status"; fi; \
exit "$$report_status"
endef

ifdef SCENARIO_FILE
  export TOOLS_PERF_SCENARIO_FILE := $(SCENARIO_FILE)
endif

# -- Targets ----------------------------------------------------------------

help: ## Show this help
	@grep -E '^[a-z][a-z0-9_-]+:.*## ' $(MAKEFILE_LIST) \
		| awk -F ':.*## ' '{printf "  %-26s %s\n", $$1, $$2}'

reports:
	@mkdir -p -- "$(REPORT_DIR)"

report: reports ## Generate the custom HTML dashboard from saved Locust CSVs
	$(REPORT_CMD)

# -- Full runs --------------------------------------------------------------

V3_DAILY_USERS := AdvisoryUserV3 AnalysisUserV3 GroupUserV3 ImporterUserV3 \
                  AdvisoryLabelUserV3 LicenseUserV3 PurlUserV3 \
                  SBOMUserV3 VulnerabilityUserV3 CorrelationUserV3

test: test-daily ## Run the endpoint groups shown in the daily dashboard (default)

test-daily: reports ## Run the daily dashboard v3 endpoint groups
	@$(call RUN_AND_REPORT,$(V3_DAILY_USERS) $(call BASE,daily))

test-v2: reports ## Run all v2 tests
	@export TOOLS_PERF_API_VERSION=v2; \
	$(call RUN_AND_REPORT,$(call BASE,v2-all))

test-v3: reports ## Run all v3 tests
	@$(call RUN_AND_REPORT,$(call BASE,v3-all))

test-all: reports ## Run v2 and v3 tests together
	@TOOLS_PERF_API_VERSION=all $(call RUN_AND_REPORT,$(call BASE,v2v3-all))

# -- Read-only runs (safe for prod / read replicas) -------------------------
# Explicitly list user classes that have readonly tasks to avoid Locust
# errors on classes that only have mutate tasks (e.g. SBOMLabelUserV3).

V3_READONLY := AdvisoryUserV3 AnalysisUserV3 GroupUserV3 ImporterUserV3 \
               LicenseUserV3 MiscUserV3 OrganizationUserV3 ProductUserV3 \
               PurlUserV3 SBOMUserV3 VulnerabilityUserV3 WeaknessUserV3 \
               AdvisoryLabelUserV3 CorrelationUserV3 WebsiteUser

test-readonly: reports ## Run only read-only v3 tests
	@$(call RUN_AND_REPORT,$(V3_READONLY) $(call BASE,v3-readonly) --tags readonly)


# -- Cross-cutting tag runs -------------------------------------------------

test-slow: reports ## Run v3 slow queries only
	@$(call RUN_AND_REPORT,$(call BASE,v3-slow) --tags slow)

test-correlation: reports ## Run correlation engine endpoint tests
	@status=0; \
	uv run python capabilities.py --host "$(HOST)" --require correlation || status=$$?; \
	if [ "$$status" -eq 2 ]; then exit 0; fi; \
	if [ "$$status" -ne 0 ]; then exit "$$status"; fi; \
	$(call RUN_AND_REPORT,CorrelationUserV3 $(call BASE,correlation))

# -- Utilities ---------------------------------------------------------------

test-website: reports ## Run website UI tests only
	@$(call RUN_AND_REPORT,WebsiteUser $(call BASE,website))

ui: ## Launch interactive web UI (no timeout)
	$(LOCUST) --host $(HOST)

# Default A/B to the two most recent _stats.csv files (latest-1 vs latest).
A ?= $(shell ls -t -- "$(REPORT_DIR)"/*_stats.csv 2>/dev/null | sed -n '2p')
B ?= $(shell ls -t -- "$(REPORT_DIR)"/*_stats.csv 2>/dev/null | sed -n '1p')

compare-detail: COMPARE_FLAGS = --detail
compare-csv: COMPARE_FLAGS = --format csv

compare: ## Compare aggregates (default: latest-1 vs latest)
compare-detail: ## Compare per-endpoint (default: latest-1 vs latest)
compare-csv: ## Compare as CSV (default: latest-1 vs latest)
compare compare-detail compare-csv:
	@if [ -z "$(A)" ] || [ -z "$(B)" ]; then \
		echo "Need at least 2 reports in $(REPORT_DIR)/. Run tests first." >&2; exit 1; fi
	@if [ "$@" != "compare-csv" ]; then \
		echo "Baseline: $(A)"; echo "Current:  $(B)"; echo; fi
	@uv run python compare.py "$(A)" "$(B)" $(COMPARE_FLAGS)

clean: ## Remove Locust CSVs, HTML and cache for this REPORT_DIR only
	rm -f -- $(foreach suffix,stats stats_history failures exceptions,"$(REPORT_DIR)"/*_$(suffix).csv "$(REPORT_DIR)"/*_$(suffix).csv.gz) \
		"$(REPORT_DIR)/index.html" "$(REPORT_DIR)/.locust-report-cache.json" "$(REPORT_DIR)/reports/"*.html
