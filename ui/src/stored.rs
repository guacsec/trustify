//! State of a view kept in the session storage of the browser, so that it is restored when
//! navigating back to the view (e.g. the page of a list).
//!
//! Preferences of the user are kept in the local storage instead, so they outlive the session.
//!
//! Storage is a convenience: if it isn't available (e.g. disabled), the defaults are used.

use patternfly_yew::prelude::*;
use serde::{Serialize, de::DeserializeOwned};
use web_sys::Storage;
use yew::prelude::*;

/// The key of a stored value of a view.
fn storage_key(view: &str, name: &str) -> String {
    format!("trustify.{view}.{name}")
}

fn session() -> Option<Storage> {
    gloo_utils::window().session_storage().ok().flatten()
}

fn local() -> Option<Storage> {
    gloo_utils::window().local_storage().ok().flatten()
}

/// Load a stored value, `None` if there is none or it can't be read.
fn load<T: DeserializeOwned>(storage: Option<Storage>, key: &str) -> Option<T> {
    let value = storage?.get_item(key).ok().flatten()?;
    serde_json::from_str(&value)
        .inspect_err(|err| log::debug!("ignoring stored value of {key}: {err}"))
        .ok()
}

/// Store a value, ignoring an unavailable storage.
fn save<T: Serialize>(storage: Option<Storage>, key: &str, value: &T) {
    let Some(storage) = storage else {
        return;
    };
    match serde_json::to_string(value) {
        Ok(value) => {
            if let Err(err) = storage.set_item(key, &value) {
                log::debug!("failed to store {key}: {err:?}");
            }
        }
        Err(err) => log::debug!("failed to serialize {key}: {err}"),
    }
}

/// The pagination of a view, restored from and kept in the session storage.
#[hook]
pub fn use_stored_pagination(view: &'static str, total: Option<usize>) -> UsePagination {
    let key = storage_key(view, "pagination");
    let pagination = use_pagination(total, {
        let key = key.clone();
        move || load(session(), &key).unwrap_or_default()
    });
    use_effect_with((key, pagination.control), |(key, control)| {
        save(session(), key, control)
    });
    pagination
}

/// A text of a view (e.g. its search), restored from and kept in the session storage.
#[hook]
pub fn use_stored_text(view: &'static str, name: &'static str) -> UseStateHandle<String> {
    let key = storage_key(view, name);
    let state = use_state_eq({
        let key = key.clone();
        move || load::<String>(session(), &key).unwrap_or_default()
    });
    use_effect_with((key, (*state).clone()), |(key, value)| {
        save(session(), key, value)
    });
    state
}

/// A preference of the user, restored from and kept in the local storage.
#[hook]
pub fn use_preference<T>(name: &'static str) -> UseStateHandle<T>
where
    T: Serialize + DeserializeOwned + Default + Clone + PartialEq + 'static,
{
    let key = storage_key("preferences", name);
    let state = use_state_eq({
        let key = key.clone();
        move || load::<T>(local(), &key).unwrap_or_default()
    });
    use_effect_with((key, (*state).clone()), |(key, value)| {
        save(local(), key, value)
    });
    state
}
