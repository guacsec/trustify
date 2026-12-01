//! Statement-level triggers fire for every statement, even one changing no row, like an insert
//! whose rows all conflict, or an update of columns verdicts don't read. Each of those invalidated
//! the verdicts of every SBOM. Now a statement only invalidates them if it changes rows, and an
//! update only if it changes one of the columns verdicts read.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Clone, Copy)]
enum Operation {
    Insert,
    Update,
    Delete,
}

impl Operation {
    fn event(self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }

    /// Suffix of the trigger's name.
    fn suffix(self) -> &'static str {
        match self {
            Self::Insert => "ins",
            Self::Update => "upd",
            Self::Delete => "del",
        }
    }

    fn transition_tables(self) -> &'static str {
        match self {
            Self::Insert => "NEW TABLE AS new_rows",
            Self::Update => "OLD TABLE AS old_rows NEW TABLE AS new_rows",
            Self::Delete => "OLD TABLE AS old_rows",
        }
    }
}

use Operation::{Delete, Insert, Update};

/// A table verdicts read, whose changes invalidate the verdicts of every SBOM.
struct Input {
    table: &'static str,
    /// The operations which invalidate verdicts, the same as before this migration.
    operations: &'static [Operation],
    /// The primary key and the columns verdicts read. An update only invalidates verdicts if it
    /// changes one of them. Empty treats every updated row as changed.
    ///
    /// The primary key makes rows swapping values count as changed.
    columns: &'static [&'static str],
}

const INPUTS: &[Input] = &[
    Input {
        table: "correlation_provider_alias",
        operations: &[Insert, Update, Delete],
        columns: &[],
    },
    Input {
        table: "remediation",
        operations: &[Insert, Update, Delete],
        columns: &[
            "id",
            "advisory_id",
            "vulnerability_id",
            "category",
            "details",
            "url",
        ],
    },
    Input {
        table: "remediation_purl_status",
        operations: &[Insert, Update, Delete],
        columns: &[],
    },
    Input {
        table: "remediation_cpe_assertion",
        operations: &[Insert, Update, Delete],
        columns: &[],
    },
    Input {
        table: "remediation_hash_assertion",
        operations: &[Insert, Update, Delete],
        columns: &[],
    },
    Input {
        table: "remediation_product_identifier_assertion",
        operations: &[Insert, Update, Delete],
        columns: &[],
    },
    Input {
        table: "organization",
        operations: &[Insert, Update, Delete],
        columns: &["id", "name"],
    },
    Input {
        table: "assertion_context",
        operations: &[Insert, Update, Delete],
        columns: &["id", "category", "name"],
    },
    Input {
        table: "advisory",
        operations: &[Update, Delete],
        columns: &[
            "id",
            "identifier",
            "labels",
            "deprecated",
            "issuer_id",
            "publisher_namespace",
        ],
    },
    Input {
        table: "vulnerability",
        operations: &[Update],
        columns: &["id", "title"],
    },
    Input {
        table: "sbom",
        operations: &[Update],
        columns: &["sbom_id", "node_id", "suppliers"],
    },
    Input {
        table: "sbom_package",
        operations: &[Update],
        columns: &["sbom_id", "node_id", "supplier"],
    },
    Input {
        table: "sbom_node",
        operations: &[Update],
        columns: &["sbom_id", "node_id", "name"],
    },
];

/// Verdicts read remediations through the assertions they remediate, never through product
/// statuses, so changes of these no longer invalidate them.
const NOT_INPUTS: &[&str] = &["remediation_product_status"];

/// Invalidate the verdicts of every SBOM, unless the transaction defers it (see m0002710).
const INVALIDATE: &str = r#"CREATE FUNCTION correlation_verdict_invalidate() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('trustify.correlation_defer_invalidation', true) IS DISTINCT FROM 'on' THEN
        UPDATE correlation_verdict_revision SET revision = revision + 1, changed_at = clock_timestamp();
    END IF;
END $$"#;

/// Invalidate verdicts if the statement changed rows.
const ROWS_CHANGED: &str = r#"CREATE FUNCTION correlation_verdict_input_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM old_rows) THEN
            PERFORM correlation_verdict_invalidate();
        END IF;
    ELSIF EXISTS (SELECT 1 FROM new_rows) THEN
        PERFORM correlation_verdict_invalidate();
    END IF;
    RETURN NULL;
END $$"#;

/// The function invalidating verdicts on an update of the table changing one of its columns.
fn columns_changed_function(input: &Input) -> String {
    format!("correlation_verdict_input_{}_changed", input.table)
}

fn columns_changed(input: &Input) -> String {
    let columns = input.columns.join(", ");
    format!(
        r#"CREATE FUNCTION {}() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT {columns} FROM old_rows EXCEPT ALL SELECT {columns} FROM new_rows) THEN
        PERFORM correlation_verdict_invalidate();
    END IF;
    RETURN NULL;
END $$"#,
        columns_changed_function(input)
    )
}

/// As left by m0002610 and m0002710.
const GLOBAL_CHANGED: &str = r#"CREATE FUNCTION correlation_verdict_global_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('trustify.correlation_defer_invalidation', true) = 'on' THEN
        RETURN NULL;
    END IF;
    UPDATE correlation_verdict_revision SET revision = revision + 1, changed_at = clock_timestamp();
    RETURN NULL;
END $$"#;

/// The statements of the global trigger of m0002610 on a table, invalidating verdicts on `events`.
fn global_trigger(table: &str, events: &str) -> String {
    format!(
        "CREATE TRIGGER correlation_verdict_global_changed AFTER {events} ON {table} FOR EACH STATEMENT EXECUTE FUNCTION correlation_verdict_global_changed()"
    )
}

fn input_trigger_name(operation: Operation) -> String {
    format!("correlation_verdict_input_changed_{}", operation.suffix())
}

// All identifiers in the statements are constants of this migration.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut statements = vec![INVALIDATE.to_string(), ROWS_CHANGED.to_string()];
        for input in INPUTS {
            if !input.columns.is_empty() {
                statements.push(columns_changed(input));
            }
            statements.push(format!(
                "DROP TRIGGER correlation_verdict_global_changed ON {}",
                input.table
            ));
            for &operation in input.operations {
                let function = match operation {
                    Update if !input.columns.is_empty() => columns_changed_function(input),
                    _ => "correlation_verdict_input_changed".to_string(),
                };
                statements.push(format!(
                    "CREATE TRIGGER {} AFTER {} ON {} REFERENCING {} FOR EACH STATEMENT EXECUTE FUNCTION {function}()",
                    input_trigger_name(operation),
                    operation.event(),
                    input.table,
                    operation.transition_tables(),
                ));
            }
        }
        for table in NOT_INPUTS {
            statements.push(format!(
                "DROP TRIGGER correlation_verdict_global_changed ON {table}"
            ));
        }
        statements.push("DROP FUNCTION correlation_verdict_global_changed()".to_string());

        manager
            .get_connection()
            .execute_unprepared(&statements.join(";\n"))
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut statements = vec![GLOBAL_CHANGED.to_string()];
        for input in INPUTS {
            for &operation in input.operations {
                statements.push(format!(
                    "DROP TRIGGER IF EXISTS {} ON {}",
                    input_trigger_name(operation),
                    input.table
                ));
            }
            let events = input
                .operations
                .iter()
                .map(|operation| operation.event())
                .collect::<Vec<_>>()
                .join(" OR ");
            statements.push(global_trigger(input.table, &events));
            if !input.columns.is_empty() {
                statements.push(format!(
                    "DROP FUNCTION IF EXISTS {}()",
                    columns_changed_function(input)
                ));
            }
        }
        for table in NOT_INPUTS {
            statements.push(global_trigger(table, "INSERT OR UPDATE OR DELETE"));
        }
        statements.push("DROP FUNCTION IF EXISTS correlation_verdict_input_changed()".to_string());
        statements.push("DROP FUNCTION IF EXISTS correlation_verdict_invalidate()".to_string());

        manager
            .get_connection()
            .execute_unprepared(&statements.join(";\n"))
            .await?;
        Ok(())
    }
}
