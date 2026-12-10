use sea_query::{Expr, ExprTrait, IntoColumnRef, SimpleExpr, Value};

/// `IS [NOT] TRUE/FALSE` that emits a literal, not a bound parameter.
///
/// `Expr::col(..).is_not(true)` via `sea_query` binds `TRUE` as `$n`, which Postgres
/// rejects after `IS [NOT]` (expects literal `TRUE`/`FALSE`). This uses `Constant` to
/// emit `IS NOT TRUE` literally, matching the partial index `WHERE deprecated IS NOT TRUE`.
pub trait IsNotBoolExt: IntoColumnRef + Sized {
    /// `"<col> IS NOT <bool>"` with a literal `TRUE`/`FALSE`.
    fn is_not(self, value: bool) -> SimpleExpr {
        Expr::col(self)
            .is_not(Expr::Constant(Value::Bool(Some(value))))
            .into()
    }

    /// `"<col> IS <bool>"` with a literal `TRUE`/`FALSE`.
    fn is(self, value: bool) -> SimpleExpr {
        Expr::col(self)
            .is(Expr::Constant(Value::Bool(Some(value))))
            .into()
    }
}

impl<T: IntoColumnRef> IsNotBoolExt for T {}
