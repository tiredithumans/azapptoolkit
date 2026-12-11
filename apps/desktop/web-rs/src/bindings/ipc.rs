//! The single door from the bindings to the Tauri IPC bridge
//! ([`super::tauri_bridge`]).
//!
//! Every command here rejects with a `UiError` object, but Tauri itself rejects
//! with a plain **string** whenever the call never reached the command:
//! arguments that do not match the parameter list ("invalid args `tenantId` for
//! command …"), an unknown command, or a plugin permission the capability file
//! does not grant. A wrapper that decoded every rejection as a `UiError` and
//! `unwrap`ped it (what the `tauri-sys` crate did) panicked on that string, and
//! the panic hook aborted the whole WASM instance — the window froze with no
//! toast.
//!
//! [`invoke_result`] therefore decodes in two steps. The bridge hands back
//! whatever the Promise settled with; a rejection is read as a
//! `serde_json::Value` first, and a reply as JSON text. A rejection that is not
//! a `UiError`, a reply that does not match the binding's type, and arguments
//! that cannot be encoded all become `UiError { code: "ipc", .. }` on the action
//! that caused them.
//!
//! The reply is decoded from text, not through a `Value`, for cost: a `Value`
//! would build the whole document as a tree — every row of a tenant-wide list
//! an allocated map — only to walk it again into the binding's type. From text
//! the typed decode allocates only the binding's own values.
//! `repo_invariants/ipc.rs` pins that no binding reaches the bridge except
//! through this module (commands) and `events.rs` (event streams).

use azapptoolkit_dto::UiError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::tauri_bridge;

/// The infallible call, for commands whose backend signature has no `Result`
/// (cache stats, cancel flags, the auth config read, …): they cannot reject
/// with a `UiError`, and the only failures left — a wrong argument shape or a
/// wrong return type — are pinned at test time by `repo_invariants/ipc.rs` (arg
/// keys, fallibility, return type) and, for the Pages demo, by
/// `demo_fixture_coverage.rs`. A fallible command bound through it fails that
/// rule, because this panics on a rejection.
///
/// # Panics
///
/// On a rejection, or a reply that does not decode as `T`: either is a binding
/// that disagrees with its command, which the tests above exist to catch.
pub(crate) async fn invoke<T: DeserializeOwned>(cmd: &str, args: impl Serialize) -> T {
    match settle(cmd, args).await {
        Ok(reply) => reply,
        Err(e) => panic!("infallible command {}", e.message),
    }
}

/// Invokes a fallible command, mapping every failure to a `UiError`.
///
/// A `UiError` rejection passes through unchanged (so `is_reauth_fatal` and
/// the session-dead handling still see the real code); any other rejection,
/// and a reply that does not decode as `T`, becomes code `ipc`.
pub(crate) async fn invoke_result<T: DeserializeOwned>(
    cmd: &str,
    args: impl Serialize,
) -> Result<T, UiError> {
    settle(cmd, args).await
}

/// One call through the bridge, with every failure as a `UiError`. Named apart
/// from the two entry points so the scans that read `invoke(`/`invoke_result(`
/// call sites for their command literal see only real bindings.
async fn settle<T: DeserializeOwned>(cmd: &str, args: impl Serialize) -> Result<T, UiError> {
    let ipc = |what: &str, detail: String| {
        UiError::new("ipc", format!("`{cmd}` {what}: {detail}"), false)
    };
    let args =
        tauri_bridge::args_value(&args).map_err(|e| ipc("could not send its arguments", e))?;
    match tauri_bridge::call(cmd, &args).await {
        Ok(reply) => {
            let text = tauri_bridge::json_text(&reply)
                .map_err(|e| ipc("returned a reply this window could not read", e))?;
            decode_ok(cmd, &text)
        }
        Err(rejection) => {
            // A rejection with no useful JSON form (a thrown `Error` object
            // stringifies to `{}`) is reported by its debug form instead.
            let value = tauri_bridge::json_text(&rejection)
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .filter(|v| !matches!(v, Value::Object(map) if map.is_empty()))
                .unwrap_or_else(|| Value::String(format!("{rejection:?}")));
            Err(ui_error_from_rejection(cmd, value))
        }
    }
}

/// Decodes a command's reply (raw JSON text) as the binding's type, or names
/// the mismatch.
fn decode_ok<T: DeserializeOwned>(cmd: &str, json: &str) -> Result<T, UiError> {
    serde_json::from_str(json).map_err(|e| {
        UiError::new(
            "ipc",
            format!("`{cmd}` returned a reply this window could not read: {e}"),
            false,
        )
    })
}

/// A rejection as a `UiError`: the command's own error when it is one, else a
/// non-retryable `ipc` error carrying whatever Tauri said.
fn ui_error_from_rejection(cmd: &str, value: Value) -> UiError {
    if let Ok(e) = UiError::deserialize(&value) {
        return e;
    }
    let detail = match value {
        Value::String(s) => s,
        other => other.to_string(),
    };
    UiError::new("ipc", format!("`{cmd}` failed: {detail}"), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_ui_error_rejection_passes_through_field_for_field() {
        let e = ui_error_from_rejection(
            "list_applications",
            json!({ "code": "throttled", "message": "slow down", "retryable": true }),
        );
        assert_eq!(e.code, "throttled");
        assert_eq!(e.message, "slow down");
        assert!(e.retryable);

        let dead = ui_error_from_rejection(
            "list_applications",
            json!({ "code": "refresh_missing", "message": "sign in", "retryable": false }),
        );
        assert_eq!(dead.code, "refresh_missing");
        assert!(
            dead.is_reauth_fatal(),
            "a dead session must still reach the re-auth path"
        );
    }

    #[test]
    fn a_tauri_string_rejection_becomes_an_ipc_error_not_a_panic() {
        let e = ui_error_from_rejection(
            "get_application_detail",
            Value::String(
                "invalid args `tenantId` for command `get_application_detail`: missing field"
                    .into(),
            ),
        );
        assert_eq!(e.code, "ipc");
        assert!(
            e.message.contains("invalid args `tenantId`"),
            "{}",
            e.message
        );
        assert!(
            e.message.contains("get_application_detail"),
            "{}",
            e.message
        );
        assert!(!e.retryable);
        assert!(!e.is_reauth_fatal());
    }

    #[test]
    fn any_other_rejection_shape_becomes_an_ipc_error() {
        for value in [Value::Null, json!({ "foo": 1 }), json!([1, 2]), json!(7)] {
            let e = ui_error_from_rejection("x", value.clone());
            assert_eq!(e.code, "ipc", "{value}");
            assert!(!e.retryable);
        }
    }

    #[test]
    fn replies_decode_as_the_binding_type_or_name_the_mismatch() {
        assert!(decode_ok::<()>("cancel_audit", "null").is_ok());
        assert_eq!(decode_ok::<Option<u32>>("x", "null").unwrap(), None);
        assert_eq!(decode_ok::<Vec<u32>>("x", "[1, 2]").unwrap(), vec![1, 2]);

        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct Status {
            sp_index_truncated: bool,
        }
        let e = decode_ok::<Status>(
            "get_directory_index_status",
            &json!({ "spIndexTruncated": false }).to_string(),
        )
        .unwrap_err();
        assert_eq!(e.code, "ipc");
        assert!(
            e.message.contains("get_directory_index_status"),
            "{}",
            e.message
        );
    }

    /// A row list decodes from the reply's text straight into its type.
    #[test]
    fn a_reply_decodes_from_text_in_one_pass() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct Row {
            id: String,
            count: usize,
        }
        let rows: Vec<Row> = decode_ok(
            "list_rows",
            r#"[{"id":"a","count":1},{"id":"b","count":2}]"#,
        )
        .unwrap();
        assert_eq!(
            rows,
            vec![
                Row {
                    id: "a".into(),
                    count: 1
                },
                Row {
                    id: "b".into(),
                    count: 2
                },
            ]
        );
    }
}
