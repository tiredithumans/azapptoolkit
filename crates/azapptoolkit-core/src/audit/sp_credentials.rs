//! Rule 28 (net-new): credentials added directly to a service principal.
//!
//! A secret or certificate on the service principal signs in as the app just
//! like one on its app registration, but the Entra admin center doesn't list it
//! and removing the registration's credentials leaves it working, so it is a
//! known way to keep access. Microsoft-owned apps are not excluded: that is
//! where an attacker puts one.
//!
//! The rows hold only what judging needs. `key`, `hint` and `secretText` have
//! no field here, so they can't reach a log or an export.

use std::collections::HashMap;

use jiff::Timestamp;
use serde::Deserialize;

use super::credentials::is_expired;
use super::permissions::PTS_DIRECT_SP_CREDENTIAL;
use super::types::{AuditItem, AuditPrincipalKind, RiskLevel, issue};

/// The AI agent principals, which the service principal list returns too.
/// Microsoft says properties that don't apply to one "return `null` or default
/// values", and lists neither credential collection for either
/// ([agentIdentityBlueprintPrincipal](https://learn.microsoft.com/graph/api/resources/agentidentityblueprintprincipal),
/// [agentIdentity](https://learn.microsoft.com/graph/api/resources/agentidentity)).
const AGENT_TYPES: [&str; 2] = [
    "#microsoft.graph.agentIdentity",
    "#microsoft.graph.agentIdentityBlueprintPrincipal",
];

/// One `/servicePrincipals` row of the audit's credential read. Property names
/// are those of `servicePrincipal`, `keyCredential` and `passwordCredential` in
/// <https://graph.microsoft.com/v1.0/$metadata>.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpCredentialRow {
    pub id: String,
    /// Sent for a type derived from `servicePrincipal`, `$select` or not. It is
    /// the only thing that tells a blueprint principal apart: its
    /// `servicePrincipalType` is `Application`.
    #[serde(default, rename = "@odata.type")]
    pub odata_type: Option<String>,
    #[serde(default)]
    pub service_principal_type: Option<String>,
    /// `None` = Graph didn't send it, which is unknown and never "none", except
    /// on an agent principal (`AGENT_TYPES`): both collections are
    /// `Nullable="false"`, so any other principal without credentials answers
    /// `[]`.
    #[serde(default)]
    pub password_credentials: Option<Vec<SpCredential>>,
    /// As above.
    #[serde(default)]
    pub key_credentials: Option<Vec<SpCredential>>,
}

impl SpCredentialRow {
    /// Whether finding nothing on this row means it holds nothing: both
    /// collections came back, or it is an agent principal, which has none to
    /// send. Credentials an agent principal does come with are judged like any
    /// other's.
    pub fn is_complete(&self) -> bool {
        let agent = self
            .odata_type
            .as_deref()
            .is_some_and(|t| AGENT_TYPES.contains(&t));
        agent || (self.password_credentials.is_some() && self.key_credentials.is_some())
    }
}

/// One entry of either collection. `usage` exists on keys only.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpCredential {
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub end_date_time: Option<Timestamp>,
    #[serde(default)]
    pub usage: Option<String>,
    #[serde(default)]
    pub custom_key_identifier: Option<String>,
}

impl SpCredential {
    fn has_usage(&self, usage: &str) -> bool {
        self.usage
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(usage))
    }

    /// `customKeyIdentifier` in one spelling (Graph writes the same bytes as
    /// base64 or hex); `None` when empty, so two missing ones never match.
    fn identifier(&self) -> Option<String> {
        let raw = self.custom_key_identifier.as_deref()?.trim();
        (!raw.is_empty())
            .then(|| crate::thumbprint::canonical(raw).unwrap_or_else(|| raw.to_string()))
    }

    fn shares_identifier(&self, other: &Self) -> bool {
        self.identifier()
            .is_some_and(|i| Some(i) == other.identifier())
    }

    fn shares_key_id(&self, other: &Self) -> bool {
        match (self.key_id.as_deref(), other.key_id.as_deref()) {
            (Some(a), Some(b)) => !a.is_empty() && a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }
}

/// An active credential that signs in as the service principal. Always named
/// with its key id: a planted one can copy a real one's display name, and both
/// removal cmdlets take the id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectSpCredential {
    kind: &'static str,
    name: Option<String>,
    key_id: Option<String>,
    expires: Option<Timestamp>,
}

impl DirectSpCredential {
    fn new(kind: &'static str, credential: &SpCredential) -> Self {
        let filled = |s: &Option<String>| s.clone().filter(|s| !s.trim().is_empty());
        Self {
            kind,
            name: filled(&credential.display_name),
            key_id: filled(&credential.key_id),
            expires: credential.end_date_time,
        }
    }
}

impl std::fmt::Display for DirectSpCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind)?;
        if let Some(name) = &self.name {
            write!(f, " \"{name}\"")?;
        }
        match &self.key_id {
            Some(id) => write!(f, " with key ID {id}")?,
            None => f.write_str(" with no key ID")?,
        }
        match self.expires {
            Some(end) => write!(f, " (expires {})", end.strftime("%Y-%m-%d")),
            None => f.write_str(" (no expiry)"),
        }
    }
}

/// The active sign-in credentials on one service principal. Left out:
///
/// - a managed identity's: Azure issues and rotates those;
/// - expired ones, by the audit's shared whole-day rule;
/// - token-encryption keys (usage `Encrypt`): they encrypt tokens for the app
///   and can't sign in;
/// - a live SAML token-signing set. Entra stores one certificate as a `Sign`
///   key, a `Verify` key and the private key's password. "All the objects have
///   the same value of customKeyIdentifier", and the password "and the
///   associated private key object have the same value of keyId"
///   (`servicePrincipal: addTokenSigningCertificate`; the
///   `application-saml-sso-configure-api` tutorial writes the same three). So
///   all three parts must be there, and an expired `Sign` key excuses nothing:
///   its whole set has expired with it. A set holds one of each, so when two
///   certificates (or two passwords) claim it, neither is excused: the label is
///   free text and can't say which one is Entra's.
///
/// Everything else counts, a `Verify` certificate without its `Sign` twin and a
/// key whose usage is missing or new included. What this can't see: a whole
/// set somebody else made, or a `Verify` key or password that replaced the one
/// in a live set and copies its label (and the password's `keyId`).
fn direct_sign_in_credentials(row: &SpCredentialRow, now: Timestamp) -> Vec<DirectSpCredential> {
    if row
        .service_principal_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("ManagedIdentity"))
    {
        return Vec::new();
    }
    let (signing, others): (Vec<_>, Vec<_>) = row
        .key_credentials
        .iter()
        .flatten()
        .partition(|k| k.has_usage("Sign"));
    let certificates: Vec<&SpCredential> = others
        .into_iter()
        .filter(|k| !k.has_usage("Encrypt"))
        .collect();
    let secrets: Vec<&SpCredential> = row.password_credentials.iter().flatten().collect();

    let mut excused: Vec<&SpCredential> = Vec::new();
    for s in signing.iter().filter(|s| !is_expired(s.end_date_time, now)) {
        let verify: Vec<&SpCredential> = certificates
            .iter()
            .copied()
            .filter(|c| s.shares_identifier(c))
            .collect();
        let password: Vec<&SpCredential> = secrets
            .iter()
            .copied()
            .filter(|p| s.shares_identifier(p) && s.shares_key_id(p))
            .collect();
        if verify.is_empty() || password.is_empty() {
            continue;
        }
        for claims in [verify, password] {
            if let [only] = claims[..] {
                excused.push(only);
            }
        }
    }
    let mut out = Vec::new();
    for (kind, candidates) in [("secret", &secrets), ("certificate", &certificates)] {
        for c in candidates.iter().copied() {
            let in_signing_set = excused.iter().any(|e| std::ptr::eq(*e, c));
            if !in_signing_set && !is_expired(c.end_date_time, now) {
                out.push(DirectSpCredential::new(kind, c));
            }
        }
    }
    out
}

/// Every service principal in `rows` with at least one active direct
/// credential, by object id: what admits an SP-only row and what
/// [`apply_direct_sp_credentials`] scores, so neither can disagree.
pub fn direct_sp_credentials(
    rows: &[SpCredentialRow],
    now: Timestamp,
) -> HashMap<String, Vec<DirectSpCredential>> {
    rows.iter()
        .map(|row| (row.id.clone(), direct_sign_in_credentials(row, now)))
        .filter(|(_, credentials)| !credentials.is_empty())
        .collect()
}

/// Rule 28 (net-new): a **post-pass** like Rule 22's, because the credentials
/// come from a tenant-wide read joined per principal. Scores once however many
/// there are, and names each. Advice only: whether something still signs in
/// with one is the admin's call.
///
/// The advice must not cost a certificate somebody meant to keep. Graph returns
/// `key` only when `keyCredentials` is selected on a single object
/// ([keyCredential](https://learn.microsoft.com/graph/api/resources/keycredential)),
/// so writing back what any other read returned would wipe the ones to keep.
/// And two certificates that claim one SAML signing set are both listed, so one
/// of them can be the set's own.
pub fn apply_direct_sp_credentials(item: &mut AuditItem, credentials: &[DirectSpCredential]) {
    if credentials.is_empty() {
        return;
    }
    item.risk_score += PTS_DIRECT_SP_CREDENTIAL;
    item.risk_level = RiskLevel::from_score(item.risk_score);
    let named: Vec<String> = credentials.iter().map(ToString::to_string).collect();
    item.issues.push(format!(
        "{} {}",
        issue::DIRECT_SP_CREDENTIALS,
        named.join(", ")
    ));
    let move_first = if item.principal_kind == AuditPrincipalKind::Application {
        " If something still does, add a credential to the app registration and switch it over \
         first."
    } else {
        ""
    };
    item.recommendations.push(format!(
        "Check what signs in with the credentials on the service principal; the Entra admin \
         center doesn't list them.{move_first} If the app uses SAML single sign-on, one of them \
         may be its signing certificate: check single sign-on before removing anything. Remove a \
         credential by its key ID with Microsoft Graph PowerShell: \
         Remove-MgServicePrincipalPassword for a secret, Remove-MgServicePrincipalKey for a \
         certificate. The second needs the private key of a certificate already on the service \
         principal. Without one, read the certificates with Get-MgServicePrincipal \
         -ServicePrincipalId <object ID> -Property KeyCredentials, then write back the ones to \
         keep, both the Sign and the Verify entry of each, with Update-MgServicePrincipal \
         -KeyCredentials. Read them exactly that way: any other read returns them without their \
         keys, and writing those back destroys them"
    ));
}

#[cfg(test)]
mod tests {
    use super::super::scoring::{SpAuditInput, score_application, score_service_principal};
    use super::super::types::{AppPermissions, RemediationKind};
    use super::*;
    use crate::models::Application;
    use serde_json::{Value, json};

    /// Before every documented end date below.
    fn now() -> Timestamp {
        "2021-06-01T00:00:00Z".parse().unwrap()
    }

    fn row(body: Value) -> SpCredentialRow {
        serde_json::from_value(body).expect("a documented body must deserialize")
    }

    fn described(body: Value) -> Vec<String> {
        direct_sign_in_credentials(&row(body), now())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The documented body of a SAML signing certificate, copied from
    /// Microsoft's "Configure SAML-based single sign-on" Graph tutorial
    /// (`/graph/application-saml-sso-configure-api`, "Option 2"): three objects,
    /// one `customKeyIdentifier`, the password under the `Sign` key's `keyId`.
    fn documented_signing_set() -> Value {
        json!({
            "id": "ef04fead-8549-4e59-b5f7-d1d8c697ec64",
            "servicePrincipalType": "Application",
            "keyCredentials": [
                {
                    "customKeyIdentifier": "5214D6BA9438F984A0CC2C856CCEA6A76EDCEC3A",
                    "endDateTime": "2027-01-22T00:00:00Z",
                    "keyId": "4c266507-3e74-4b91-aeba-18a25b450f6e",
                    "startDateTime": "2024-02-21T17:09:35Z",
                    "type": "X509CertAndPassword",
                    "usage": "Sign",
                    "key": "MIICqjCC..tFs=",
                    "displayName": "CN=AWSContoso"
                },
                {
                    "customKeyIdentifier": "5214D6BA9438F984A0CC2C856CCEA6A76EDCEC3A",
                    "endDateTime": "2027-01-22T00:00:00Z",
                    "keyId": "e35a7d11-fef0-49ad-9f3e-aacbe0a42c42",
                    "startDateTime": "2024-02-21T17:09:35Z",
                    "type": "AsymmetricX509Cert",
                    "usage": "Verify",
                    "key": "MIICqjCC..tFs=",
                    "displayName": "CN=AWSContoso"
                }
            ],
            "passwordCredentials": [
                {
                    "customKeyIdentifier": "5214D6BA9438F984A0CC2C856CCEA6A76EDCEC3A",
                    "keyId": "4c266507-3e74-4b91-aeba-18a25b450f6e",
                    "endDateTime": "2022-01-27T19:40:33Z",
                    "startDateTime": "2027-01-22T00:00:00Z",
                    "secretText": "61891f4ee44d"
                }
            ]
        })
    }

    /// The documented response of `servicePrincipal: addPassword`.
    fn documented_password() -> Value {
        json!({
            "customKeyIdentifier": null,
            "endDateTime": "2021-09-09T19:50:29.3086381Z",
            "keyId": "f0b0b335-1d71-4883-8f98-567911bfdca6",
            "startDateTime": "2019-09-09T19:50:29.3086381Z",
            "secretText": "[6gyXA5S20@MN+WRXAJ]I-TO7g1:h2P8",
            "hint": "[6g",
            "displayName": "Password friendly name"
        })
    }

    #[test]
    fn a_documented_saml_signing_set_is_no_finding() {
        assert!(described(documented_signing_set()).is_empty());
        // Graph writes the same thumbprint as base64 too (the documented
        // response of `addTokenSigningCertificate` pairs these two spellings).
        let mut set = documented_signing_set();
        set["keyCredentials"][0]["customKeyIdentifier"] = json!("2iD8ppbE+D6Kmu1ZvjM2jtQh88E=");
        for (list, i) in [("keyCredentials", 1), ("passwordCredentials", 0)] {
            set[list][i]["customKeyIdentifier"] = json!("DA20FCA696C4F83E8A9AED59BE33368ED421F3C1");
        }
        assert!(described(set).is_empty());
    }

    /// Without its `Sign` twin the same `Verify` certificate is a sign-in
    /// credential, and so is the password.
    #[test]
    fn a_verify_certificate_without_a_sign_twin_is_a_finding() {
        let mut set = documented_signing_set();
        set["keyCredentials"].as_array_mut().unwrap().remove(0);
        assert_eq!(
            described(set),
            [
                "secret with key ID 4c266507-3e74-4b91-aeba-18a25b450f6e (expires 2022-01-27)",
                "certificate \"CN=AWSContoso\" with key ID \
                 e35a7d11-fef0-49ad-9f3e-aacbe0a42c42 (expires 2027-01-22)",
            ]
        );
    }

    /// `customKeyIdentifier` is free text, so a planted credential can wear a
    /// signing set's label. The set holds one of each, so a second one takes
    /// the excuse away.
    #[test]
    fn a_second_credential_claiming_a_signing_set_is_a_finding() {
        let mut set = documented_signing_set();
        let mut planted = set["keyCredentials"][1].clone();
        planted["keyId"] = json!("11111111-2222-3333-4444-555555555555");
        set["keyCredentials"].as_array_mut().unwrap().push(planted);
        // Even with the real one's name and dates the two lines differ: the key
        // id is what tells them apart and what removal needs.
        assert_eq!(
            described(set),
            [
                "certificate \"CN=AWSContoso\" with key ID \
                 e35a7d11-fef0-49ad-9f3e-aacbe0a42c42 (expires 2027-01-22)",
                "certificate \"CN=AWSContoso\" with key ID \
                 11111111-2222-3333-4444-555555555555 (expires 2027-01-22)",
            ]
        );
    }

    /// Microsoft writes all three parts under one `customKeyIdentifier`, and
    /// the password under the `Sign` key's `keyId`
    /// (`addTokenSigningCertificate`). Anything less is no signing set, so what
    /// is left of it is reported.
    #[test]
    fn a_signing_set_with_a_part_missing_or_mislabelled_is_a_finding() {
        const VERIFY: &str = "certificate \"CN=AWSContoso\" with key ID \
                              e35a7d11-fef0-49ad-9f3e-aacbe0a42c42 (expires 2027-01-22)";
        const PASSWORD: &str =
            "secret with key ID 4c266507-3e74-4b91-aeba-18a25b450f6e (expires 2022-01-27)";
        let changed = |change: &dyn Fn(&mut Value)| {
            let mut set = documented_signing_set();
            change(&mut set);
            described(set)
        };
        assert_eq!(
            changed(&|set| set["passwordCredentials"] = json!([])),
            [VERIFY]
        );
        assert_eq!(
            changed(&|set| {
                set["keyCredentials"].as_array_mut().unwrap().remove(1);
            }),
            [PASSWORD]
        );
        // Two credentials with no label at all don't match each other.
        assert_eq!(
            changed(&|set| {
                set["keyCredentials"][0]["customKeyIdentifier"] = Value::Null;
                set["keyCredentials"][1]["customKeyIdentifier"] = Value::Null;
            }),
            [PASSWORD, VERIFY]
        );
        // A password that copies only the key id is not the set's, and it
        // can't take the excuse from the one that is.
        assert_eq!(
            changed(&|set| {
                set["passwordCredentials"][0]["customKeyIdentifier"] = Value::Null;
            }),
            [PASSWORD, VERIFY]
        );
        let planted = changed(&|set| {
            let mut copy = set["passwordCredentials"][0].clone();
            copy["customKeyIdentifier"] = Value::Null;
            copy["displayName"] = json!("planted");
            set["passwordCredentials"]
                .as_array_mut()
                .unwrap()
                .push(copy);
        });
        assert_eq!(planted.len(), 1, "{planted:?}");
        assert!(planted[0].contains("\"planted\""), "{planted:?}");
    }

    /// An expired `Sign` key belongs to a set that has expired with it, so a
    /// live certificate or password under its label is somebody's swap.
    #[test]
    fn an_expired_sign_key_excuses_nothing() {
        let mut set = documented_signing_set();
        set["keyCredentials"][0]["endDateTime"] = json!("2021-01-22T00:00:00Z");
        assert_eq!(described(set.clone()).len(), 2, "both live halves");
        // The genuine case: every part ended on the same day.
        set["keyCredentials"][1]["endDateTime"] = json!("2021-01-22T00:00:00Z");
        set["passwordCredentials"][0]["endDateTime"] = json!("2021-01-22T00:00:00Z");
        assert!(described(set).is_empty());
    }

    /// The documented token-encryption key ("Configure Microsoft Entra SAML
    /// token encryption"): `Encrypt` can't sign in. A usage we don't know, or
    /// none, is reported.
    #[test]
    fn an_encryption_key_is_no_finding_and_an_unknown_usage_is() {
        let key = |usage: Value| {
            described(json!({
                "id": "sp-1",
                "keyCredentials": [{
                    "type": "AsymmetricX509Cert", "usage": usage,
                    "keyId": "aaaaaaaa-0b0b-1c1c-2d2d-333333333333",
                    "key": "MIICADCCAW2gAwIBAgIQ5j9/b+n2Q4pDvQUCcy3…"
                }]
            }))
        };
        assert!(key(json!("Encrypt")).is_empty());
        for usage in [json!("Verify"), json!("Something"), Value::Null] {
            assert_eq!(
                key(usage),
                ["certificate with key ID aaaaaaaa-0b0b-1c1c-2d2d-333333333333 (no expiry)"]
            );
        }
    }

    #[test]
    fn a_password_counts_unless_expired_or_azure_managed() {
        let sp = |sp_type: Value| {
            row(json!({
                "id": "sp-1",
                "servicePrincipalType": sp_type,
                "passwordCredentials": [documented_password()],
                "keyCredentials": null
            }))
        };
        for sp_type in [json!("Application"), json!("Legacy"), Value::Null] {
            let found = direct_sign_in_credentials(&sp(sp_type), now());
            assert_eq!(found.len(), 1);
            assert_eq!(
                found[0].to_string(),
                "secret \"Password friendly name\" with key ID \
                 f0b0b335-1d71-4883-8f98-567911bfdca6 (expires 2021-09-09)"
            );
        }
        assert!(direct_sign_in_credentials(&sp(json!("ManagedIdentity")), now()).is_empty());
        let later = "2021-09-11T00:00:00Z".parse().unwrap();
        assert!(direct_sign_in_credentials(&sp(json!("Application")), later).is_empty());
        // Only holders are in the map that admits and scores.
        let clean = row(json!({ "id": "sp-2", "passwordCredentials": [] }));
        let map = direct_sp_credentials(&[sp(json!("Application")), clean], now());
        assert_eq!(map.keys().collect::<Vec<_>>(), ["sp-1"]);
    }

    /// An agent principal has no credentials to send, so one must not leave
    /// every run of its tenant incomplete. Known by `@odata.type` alone, and a
    /// credential it does come with is a finding.
    #[test]
    fn an_agent_principal_without_the_collections_is_complete() {
        let agent = |odata_type: Value, sp_type: &str| {
            json!({
                "@odata.type": odata_type, "id": "sp-1", "servicePrincipalType": sp_type,
                "passwordCredentials": null, "keyCredentials": null
            })
        };
        let blueprint = json!("#microsoft.graph.agentIdentityBlueprintPrincipal");
        let identity = json!("#microsoft.graph.agentIdentity");
        assert!(row(agent(blueprint.clone(), "Application")).is_complete());
        assert!(row(agent(identity, "ServiceIdentity")).is_complete());
        for (odata_type, sp_type) in [
            (Value::Null, "Application"),
            (Value::Null, "ServiceIdentity"),
            (json!("#microsoft.graph.servicePrincipal"), "Application"),
            (json!("#microsoft.graph.somethingNew"), "Application"),
        ] {
            let body = agent(odata_type, sp_type);
            assert!(!row(body.clone()).is_complete(), "{body}");
        }
        let mut holder = agent(blueprint, "Application");
        holder["passwordCredentials"] = json!([documented_password()]);
        assert_eq!(described(holder).len(), 1);
    }

    /// `[]` is a principal without credentials. A collection Graph left out, or
    /// sent as null, was not read.
    #[test]
    fn only_a_row_with_both_collections_is_complete() {
        let complete = |body: Value| row(body).is_complete();
        assert!(complete(json!({
            "id": "sp-1", "passwordCredentials": [], "keyCredentials": []
        })));
        for body in [
            json!({ "id": "sp-1" }),
            json!({ "id": "sp-1", "passwordCredentials": [] }),
            json!({ "id": "sp-1", "keyCredentials": [] }),
            json!({ "id": "sp-1", "passwordCredentials": [], "keyCredentials": null }),
        ] {
            assert!(!complete(body.clone()), "{body}");
        }
    }

    /// No part of the secret, its hint or the certificate body may be kept: a
    /// row is `Debug`, so whatever it holds can reach a log.
    #[test]
    fn a_row_keeps_no_key_material() {
        let mut set = documented_signing_set();
        set["passwordCredentials"]
            .as_array_mut()
            .unwrap()
            .push(documented_password());
        let kept = format!("{:?}", row(set));
        assert!(kept.contains("Password friendly name"));
        for secret in ["6gyXA5S20", "[6g", "61891f4ee44d", "MIICqjCC"] {
            assert!(!kept.contains(secret), "{secret} was kept");
        }
    }

    /// One row of each kind that holds nothing, and whether it is an app
    /// registered here.
    fn clean_rows() -> [(AuditItem, bool); 2] {
        let sp = SpAuditInput {
            display_name: "Foreign".into(),
            app_id: "app-1".into(),
            sp_object_id: "sp-1".into(),
            created_date_time: None,
            account_enabled: Some(true),
            app_owner_organization_id: None,
            service_principal_type: Some("Application".into()),
            disabled_by_microsoft_status: None,
        };
        let perms = AppPermissions::default();
        let app = Application::default();
        [
            (score_service_principal(&sp, &perms, now()), false),
            (score_application(&app, None, &perms, now()), true),
        ]
    }

    /// Following the advice must not wipe a certificate to keep. Graph sends
    /// `key` only for `$select=keyCredentials` on one object
    /// (`keyCredential`: "otherwise, it's always `null`"), and `Update-Mg…`
    /// replaces the whole list, so it has to say how to read them, to keep both
    /// halves of each, and that one entry may be the app's SAML certificate.
    #[test]
    fn the_removal_advice_protects_the_certificates_to_keep() {
        let credentials = direct_sign_in_credentials(
            &row(json!({ "id": "sp-1", "passwordCredentials": [documented_password()] })),
            now(),
        );
        for (mut item, _) in clean_rows() {
            apply_direct_sp_credentials(&mut item, &credentials);
            let advice = item.recommendations.last().expect("advice");
            let at = |text: &str| {
                advice
                    .find(text)
                    .unwrap_or_else(|| panic!("{text:?} is missing: {advice}"))
            };
            let sso = at("check single sign-on before removing anything");
            let first_removal = at("Remove-MgServicePrincipalPassword");
            assert!(sso < first_removal, "the warning comes first: {advice}");
            assert!(at("by its key ID") < first_removal);
            let read = at(
                "Get-MgServicePrincipal -ServicePrincipalId <object ID> -Property KeyCredentials",
            );
            let write = at("Update-MgServicePrincipal -KeyCredentials");
            assert!(read < write, "{advice}");
            at("both the Sign and the Verify entry of each");
            at("any other read returns them without their keys");
        }
    }

    #[test]
    fn the_finding_scores_once_and_advises_by_row_kind() {
        let password = row(json!({
            "id": "sp-1",
            "passwordCredentials": [documented_password(), documented_password()]
        }));
        let credentials = direct_sign_in_credentials(&password, now());
        assert_eq!(credentials.len(), 2);
        for (mut item, paired) in clean_rows() {
            let (before, fixes) = (item.risk_score, item.remediations.len());
            apply_direct_sp_credentials(&mut item, &[]);
            assert_eq!(item.risk_score, before, "nothing held, nothing scored");
            apply_direct_sp_credentials(&mut item, &credentials);
            assert_eq!(item.risk_score, before + 10, "once, not per credential");
            assert_eq!(item.risk_level, RiskLevel::from_score(item.risk_score));
            assert!(item.risk_level >= RiskLevel::Medium);
            let line = item.issues.last().unwrap();
            assert!(line.starts_with(issue::DIRECT_SP_CREDENTIALS), "{line}");
            assert_eq!(line.matches("Password friendly name").count(), 2);
            let advice = item.recommendations.last().unwrap();
            assert!(advice.contains("Remove-MgServicePrincipalPassword"));
            assert!(advice.contains("Remove-MgServicePrincipalKey"));
            assert_eq!(advice.contains("app registration"), paired, "{advice}");
            // Advice only: no Fix may appear for it.
            assert_eq!(item.remediations.len(), fixes);
            assert!(
                item.remediations
                    .iter()
                    .all(|r| r.kind != RemediationKind::RemoveExpiredCredentials)
            );
        }
    }
}
