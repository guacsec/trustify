use sea_query::{Expr, ExprTrait, IntoColumnRef, SimpleExpr, Value};

/// `IS [NOT] TRUE/FALSE` that emits a literal `TRUE`/`FALSE`, not a bound `$n`.
///
/// `Expr::col(..).is_not(true)` via `sea_query` / `sea_orm` binds `TRUE` as a `$n`
/// placeholder (`IS NOT $1`), which Postgres rejects after `IS [NOT]` (it requires a
/// literal). This uses `Constant` (inline `TRUE`/`FALSE` via `prepare_constant`) to
/// emit `"<col> IS NOT TRUE"` literally with proper quoting via `Expr::col`.
pub trait IsBoolExt: IntoColumnRef + Sized {
    /// `"<col> IS <bool>"` with a literal `TRUE`/`FALSE`.
    fn is(self, value: bool) -> SimpleExpr {
        Expr::col(self)
            .is(Expr::Constant(Value::Bool(Some(value))))
            .into()
    }

    /// `"<col> IS NOT <bool>"` with a literal `TRUE`/`FALSE`.
    fn is_not(self, value: bool) -> SimpleExpr {
        Expr::col(self)
            .is_not(Expr::Constant(Value::Bool(Some(value))))
            .into()
    }
}

impl<T: IntoColumnRef> IsBoolExt for T {}
