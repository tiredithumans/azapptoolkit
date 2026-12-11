//! The webview side of Tauri's IPC: the two things this app needs from
//! `window.__TAURI_INTERNALS__`, bound here instead of through a third-party
//! crate.
//!
//! - [`call`]: `invoke(cmd, args)`, returning the settled Promise as
//!   `Ok(reply)` / `Err(rejection)`.
//! - [`listen`]: a backend event as a [`Stream`] of payloads that unregisters
//!   its listener when dropped.
//!
//! Both sides of a call cross as JSON, which is what Tauri itself speaks:
//! arguments are `serde_json` text handed to `JSON.parse`, and a reply or an
//! event is `JSON.stringify`d and decoded by `serde_json` ([`json_text`]). No
//! value is ever converted field by field through `wasm-bindgen`, so a `None`
//! is `null` (never `undefined`) and a map is an object (never a JS `Map`).
//!
//! Nothing here is reached directly by a binding: commands go through
//! [`super::ipc`] and events through [`super::events`]
//! (`repo_invariants/ipc.rs` pins the first).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use futures_util::Stream;
use js_sys::{Function, JSON, Object, Promise, Reflect};
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

/// `window.__TAURI_INTERNALS__.<name>` and the object to call it on. An `Err`
/// means the page is not running inside Tauri (or the mock bridge is not
/// installed), which a caller reports like any other rejection.
fn internals_fn(name: &str) -> Result<(JsValue, Function), JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("no window"))?;
    let internals = Reflect::get(&window, &JsValue::from_str("__TAURI_INTERNALS__"))?;
    if internals.is_undefined() || internals.is_null() {
        return Err(JsValue::from_str(
            "the Tauri IPC bridge is not available in this window",
        ));
    }
    let function = Reflect::get(&internals, &JsValue::from_str(name))?
        .dyn_into::<Function>()
        .map_err(|_| JsValue::from_str(&format!("the Tauri IPC bridge has no `{name}`")))?;
    Ok((internals, function))
}

/// `args` as the plain JS value Tauri's `invoke` takes. `()` (JSON `null`)
/// becomes `{}`: a command with no arguments is still sent an object.
pub(super) fn args_value(args: &impl Serialize) -> Result<JsValue, String> {
    let json = serde_json::to_string(args).map_err(|e| e.to_string())?;
    let value = JSON::parse(&json).map_err(|e| format!("{e:?}"))?;
    Ok(if value.is_null() {
        Object::new().into()
    } else {
        value
    })
}

/// `value` as JSON text, for `serde_json` to decode. `undefined` reads as
/// `null`: `JSON.stringify(undefined)` is itself `undefined`, not a string.
pub(super) fn json_text(value: &JsValue) -> Result<String, String> {
    if value.is_undefined() {
        return Ok("null".to_string());
    }
    JSON::stringify(value)
        .map_err(|e| format!("{e:?}"))?
        .as_string()
        .ok_or_else(|| "the value has no JSON form".to_string())
}

/// Calls a command and waits for it to settle: `Ok` is what the Promise
/// resolved with, `Err` what it rejected with (or why the call could not be
/// made at all).
pub(super) async fn call(cmd: &str, args: &JsValue) -> Result<JsValue, JsValue> {
    let (internals, invoke) = internals_fn("invoke")?;
    let promise = invoke.call2(&internals, &JsValue::from_str(cmd), args)?;
    JsFuture::from(Promise::resolve(&promise)).await
}

/// What the event callback has delivered and the task waiting for more.
struct Queue<T> {
    items: VecDeque<T>,
    waker: Option<Waker>,
}

/// The envelope Tauri wraps every event in; only the payload is of interest.
#[derive(Deserialize)]
struct Envelope<T> {
    payload: T,
}

/// A backend event's payloads, in arrival order. The stream never ends on its
/// own; dropping it unregisters the listener.
pub(super) struct Listen<T> {
    queue: Rc<RefCell<Queue<T>>>,
    event: String,
    event_id: JsValue,
    /// The callback Tauri holds by id. It must outlive the registration.
    _callback: Closure<dyn FnMut(JsValue)>,
}

impl<T> Stream for Listen<T> {
    type Item = T;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let mut queue = self.queue.borrow_mut();
        match queue.items.pop_front() {
            Some(item) => Poll::Ready(Some(item)),
            None => {
                queue.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl<T> Drop for Listen<T> {
    fn drop(&mut self) {
        // Fire and forget: there is nobody left to tell about a failure, and a
        // listener the backend still holds only costs it a dead callback id.
        let Ok((internals, invoke)) = internals_fn("invoke") else {
            return;
        };
        let args = Object::new();
        let _ = Reflect::set(
            &args,
            &JsValue::from_str("event"),
            &JsValue::from_str(&self.event),
        );
        let _ = Reflect::set(&args, &JsValue::from_str("eventId"), &self.event_id);
        let _ = invoke.call2(
            &internals,
            &JsValue::from_str("plugin:event|unlisten"),
            &args,
        );
    }
}

/// Subscribes to `event` from any source. A payload that does not decode as
/// `T` is logged and skipped, so one malformed event cannot end the stream.
pub(super) async fn listen<T>(event: &str) -> Result<Listen<T>, JsValue>
where
    T: DeserializeOwned + 'static,
{
    let queue = Rc::new(RefCell::new(Queue {
        items: VecDeque::new(),
        waker: None,
    }));

    let sink = Rc::clone(&queue);
    let name = event.to_string();
    let callback = Closure::<dyn FnMut(JsValue)>::new(move |raw: JsValue| {
        let decoded = json_text(&raw)
            .and_then(|text| serde_json::from_str::<Envelope<T>>(&text).map_err(|e| e.to_string()));
        match decoded {
            Ok(envelope) => {
                let waker = {
                    let mut queue = sink.borrow_mut();
                    queue.items.push_back(envelope.payload);
                    queue.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
            Err(e) => leptos::logging::error!("could not read a `{name}` event: {e}"),
        }
    });

    let (internals, transform) = internals_fn("transformCallback")?;
    let handler = transform.call2(&internals, callback.as_ref(), &JsValue::FALSE)?;

    let args = Object::new();
    Reflect::set(
        &args,
        &JsValue::from_str("event"),
        &JsValue::from_str(event),
    )?;
    Reflect::set(
        &args,
        &JsValue::from_str("target"),
        &JSON::parse(r#"{"kind":"Any"}"#)?,
    )?;
    Reflect::set(&args, &JsValue::from_str("handler"), &handler)?;
    let event_id = call("plugin:event|listen", &args.into()).await?;

    Ok(Listen {
        queue,
        event: event.to_string(),
        event_id,
        _callback: callback,
    })
}
