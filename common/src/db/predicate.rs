use sea_query::{Expr, ExprTrait, IntoColumnRef};

/// `IS [NOT] TRUE/FALSE` that emits a literal `TRUE`/`FALSE`, not a bound `$n`.
///
/// `Expr::col(..).is_not(true)` via `sea_query` / `sea_orm` binds `TRUE` as a `$n`
/// placeholder (`IS NOT $1`), which Postgres rejects after `IS [NOT]` (it requires a
/// literal). This uses `Constant` (inline `TRUE`/`FALSE` via `prepare_constant`) to
/// emit `"<col> IS NOT TRUE"` literally with proper quoting via `Expr::col`.
pub trait IsBoolExt: IntoColumnRef + Sized {
    /// `"<col> IS <bool>"` with a literal `TRUE`/`FALSE`.
    fn is(self, value: bool) -> Expr {
        Expr::col(self).is(Expr::Constant(value.into()))
    }

    /// `"<col> IS NOT <bool>"` with a literal `TRUE`/`FALSE`.
    #[allow(clippy::wrong_self_convention)] // Matches SeaQuery's consuming expression builder.
    fn is_not(self, value: bool) -> Expr {
        Expr::col(self).is_not(Expr::Constant(value.into()))
    }
}

impl<T: IntoColumnRef> IsBoolExt for T {}
