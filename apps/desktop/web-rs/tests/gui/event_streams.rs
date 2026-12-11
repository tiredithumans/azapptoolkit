//! Proves the streamed-event plumbing end to end: subscribe through the real
//! `bindings::events` helpers (which go through the mocked
//! `__TAURI_INTERNALS__` `listen`/`transformCallback` path), then `emit_event`
//! and assert the payload arrives on the stream. This is what backs the four
//! progress panels (audit / bulk / site-sweep / mailbox-probe).
#![cfg(target_arch = "wasm32")]

use futures_util::StreamExt;
use wasm_bindgen_test::*;

use azapptoolkit_dto::events as names;
use azapptoolkit_web_rs::bindings::events;
use azapptoolkit_web_rs::test_support::{self as ts, fixtures};

#[wasm_bindgen_test]
async fn bulk_progress_stream_delivers_emitted_events() {
    ts::reset();
    let mut stream = events::bulk_progress()
        .await
        .expect("subscribe to bulk-progress");

    ts::emit_event(names::BULK_PROGRESS, &fixtures::bulk_progress(3, 10));

    let item = stream.next().await.expect("one progress event");
    assert_eq!(item.done, 3);
    assert_eq!(item.total, 10);
    assert!(!item.cancelled);
}

/// `tauri-sys` drops (and `log::error!`s) an event it cannot decode instead of
/// panicking, so one malformed payload must not end the stream: the next good
/// one still arrives. At the old pin the decode `unwrap` aborted the module.
#[wasm_bindgen_test]
async fn an_undecodable_event_is_dropped_and_the_stream_keeps_delivering() {
    ts::reset();
    let mut stream = events::bulk_progress()
        .await
        .expect("subscribe to bulk-progress");

    ts::emit_event(
        names::BULK_PROGRESS,
        &serde_json::json!({ "unexpected": true }),
    );
    ts::emit_event(names::BULK_PROGRESS, &fixtures::bulk_progress(3, 10));

    let item = stream
        .next()
        .await
        .expect("the good event after the bad one");
    assert_eq!(item.done, 3);
    assert_eq!(item.total, 10);
}

#[wasm_bindgen_test]
async fn site_sweep_stream_delivers_emitted_events() {
    ts::reset();
    let mut stream = events::site_sweep_progress()
        .await
        .expect("subscribe to site-sweep-progress");

    ts::emit_event(
        names::SITE_SWEEP_PROGRESS,
        &fixtures::site_sweep_progress(5, 20),
    );

    let item = stream.next().await.expect("one progress event");
    assert_eq!(item.done, 5);
    assert_eq!(item.total, 20);
}

#[wasm_bindgen_test]
async fn keyvault_sweep_stream_delivers_emitted_events() {
    ts::reset();
    let mut stream = events::keyvault_sweep_progress()
        .await
        .expect("subscribe to keyvault-sweep-progress");

    ts::emit_event(
        names::KEYVAULT_SWEEP_PROGRESS,
        &fixtures::keyvault_sweep_progress(4, 12),
    );

    let item = stream.next().await.expect("one progress event");
    assert_eq!(item.done, 4);
    assert_eq!(item.total, 12);
}
