//! The guides themselves: plain data, no markup.
//!
//! Two marks are allowed in the text, both resolved by [`text_parts`]:
//! - `**label**` is the exact on-screen text of a control elsewhere in the
//!   app. `tests/guide_labels.rs` requires each one to exist as a string in
//!   `src/`, so renaming a button fails until its guide follows. Never use it
//!   for mere emphasis.
//! - `{accel_click}` is this platform's compare gesture (`util::accel_click`).

use crate::state::{ActiveView, SecurityTab, Session};

/// A button that takes the reader to where a step happens.
pub struct Link {
    pub label: &'static str,
    /// One of the `Session` navigation helpers — never a second way to arrive.
    pub go: fn(Session),
}

pub struct Step {
    pub text: &'static str,
    pub link: Option<Link>,
}

pub struct Guide {
    pub title: &'static str,
    pub summary: &'static str,
    /// Why someone would do this, shown under the title.
    pub why: &'static str,
    /// Capability-catalog keys (`azapptoolkit_core::capabilities`), so the
    /// roles a guide names are the ones the rest of the app checks.
    pub needs: &'static [&'static str],
    /// What following the guide changes in the tenant; `None` = read-only.
    pub changes: Option<&'static str>,
    pub steps: &'static [Step],
    /// How to tell it worked.
    pub check: Step,
}

const fn step(text: &'static str) -> Step {
    Step { text, link: None }
}

const fn step_at(text: &'static str, label: &'static str, go: fn(Session)) -> Step {
    Step {
        text,
        link: Some(Link { label, go }),
    }
}

fn go_apps(s: Session) {
    s.set_view(ActiveView::Apps);
}
fn go_enterprise(s: Session) {
    s.set_view(ActiveView::EnterpriseApps);
}
fn go_new_application(s: Session) {
    // The chooser is mounted under the Enterprise Applications view.
    s.set_view(ActiveView::EnterpriseApps);
    s.open_new_app_chooser();
}
fn go_findings(s: Session) {
    s.open_security(SecurityTab::Findings);
}
fn go_credential_expiry(s: Session) {
    s.open_credentials_with_facet("all");
}
fn go_mailboxes(s: Session) {
    s.open_resource_access("mailboxes");
}
fn go_sites(s: Session) {
    s.open_resource_access("sites");
}
fn go_tester(s: Session) {
    s.set_view(ActiveView::PermissionTester);
}
fn go_dr(s: Session) {
    s.set_view(ActiveView::DisasterRecovery);
}

pub const GUIDES: &[Guide] = &[
    Guide {
        title: "Limit an app to specific mailboxes",
        summary: "Give an app mail, calendar or contacts access to the mailboxes it needs and no others.",
        why: "A Microsoft Graph application permission such as Mail.Read reaches every mailbox in the tenant unless you scope it.",
        needs: &["exchange_rbac", "app_registrations"],
        changes: Some(
            "Adding mailboxes creates or updates a group in Exchange straight away. The last step then grants the scoped access and removes the app's matching org-wide grant.",
        ),
        steps: &[
            step_at(
                "Open the app from the App Registrations list.",
                "Open App Registrations",
                go_apps,
            ),
            step("On its **API permissions** tab, choose **Grant access**."),
            step(
                "Select only the mail, calendar or contacts application permissions the app needs, then **Next**. Mixing in other kinds of permission turns scoping off.",
            ),
            step(
                "Keep **Specific mailboxes** selected, enter one address per line and choose **Add mailboxes**. If you already have a mail-enabled group, pick **Existing groups** instead.",
            ),
            step(
                "Choose **Next** and read the review: it names the permissions, the group and what will be removed. **Grant access** applies it.",
            ),
        ],
        check: step_at(
            "In the Permission Tester, pick the app and **Exchange mailbox**. A mailbox in the group should read “Has access — scoped” and any other “No access”. Exchange can take up to about two hours to apply the change.",
            "Open Permission Tester",
            go_tester,
        ),
    },
    Guide {
        title: "Limit an app to specific SharePoint sites",
        summary: "Replace access to every SharePoint site with access to the sites you choose.",
        why: "Permissions such as Sites.Read.All reach every site. Sites.Selected reaches only the sites you grant one by one, and the wizard sets it up for you.",
        needs: &["sharepoint_sites_selected", "app_registrations"],
        changes: Some(
            "The last step grants access to the sites you list, then removes the app's org-wide Sites permissions.",
        ),
        steps: &[
            step_at(
                "Open the app from the App Registrations list.",
                "Open App Registrations",
                go_apps,
            ),
            step("On its **API permissions** tab, choose **Grant access**."),
            step(
                "Select only Microsoft Graph application permissions that start with Sites, then **Next**.",
            ),
            step(
                "Keep **Specific sites** selected, enter one site URL per line and pick **Read** or **Write**.",
            ),
            step(
                "Choose **Next** and read the review, including what will be removed. **Grant access** applies it. If the wizard stays open with warnings, read them: they list anything that did not happen.",
            ),
        ],
        check: step_at(
            "In the Permission Tester, pick the app and **SharePoint resource**, then test one site you granted and one you did not.",
            "Open Permission Tester",
            go_tester,
        ),
    },
    Guide {
        title: "Set up single sign-on",
        summary: "Create an application that signs people in with SAML or OpenID Connect.",
        why: "The wizard creates the app registration and the enterprise application together, then shows the values the other product asks for.",
        needs: &["app_registrations"],
        changes: Some(
            "Choosing Create adds an app registration and an enterprise application. Assigning people gives them access immediately.",
        ),
        steps: &[
            step(
                "Find the product's SSO instructions first. SAML needs its Entity ID and Reply URL; OpenID Connect needs its redirect URIs.",
            ),
            step_at(
                "Start a **New application** and choose **Create your own application**. For a well-known product, try **Browse the Entra gallery** first.",
                "Start a new application",
                go_new_application,
            ),
            step("Pick the protocol, enter a display name and choose **Next**."),
            step(
                "Fill in the values from the product's instructions. You can leave the optional fields empty. Choose **Next**.",
            ),
            step(
                "Check the review, then choose **Create**. Copy the values shown into the other product before you close the window: an OpenID Connect client secret is shown only once.",
            ),
            step(
                "Choose **Open application**, go to its **Access** tab and assign the users or groups who should sign in.",
            ),
        ],
        check: step_at(
            "Sign in to the product as one of the people you assigned. To review the setup later, open the app from Enterprise Applications; SAML settings are on its **SSO** tab.",
            "Open Enterprise Applications",
            go_enterprise,
        ),
    },
    Guide {
        title: "Compare two apps side by side",
        summary: "Put any two app registrations, enterprise applications or managed identities next to each other.",
        why: "Useful for spotting why one app works and another does not, or for matching a new app to an existing one.",
        needs: &[],
        changes: None,
        steps: &[
            step_at(
                "Open the first app from its list. It also appears as a chip in the bar along the bottom of the window.",
                "Open App Registrations",
                go_apps,
            ),
            step(
                "Use the back link at the top left of the app to return to the list, then open the second one. It can come from a different list.",
            ),
            step(
                "{accel_click} the first app's chip in the bottom bar. Both now show side by side, and each keeps its own tabs.",
            ),
            step("Choose the same tab on both sides, such as **API permissions**, and compare."),
        ],
        check: step(
            "To go back to one app, use the expand button above the side you want to keep, or click its chip. Both stay in the bottom bar until you close them.",
        ),
    },
    Guide {
        title: "Run an audit and fix a finding",
        summary: "Scan the tenant for risky apps, then work through what it finds.",
        why: "The audit scores every app on its permissions, credentials, owners and use, and groups the problems by kind so you can fix one kind at a time.",
        needs: &["app_registrations", "audit_reports"],
        changes: Some(
            "The scan only reads. Each fix changes the app it is for, after asking you to confirm.",
        ),
        steps: &[
            step_at(
                "Open Security and choose **Run audit**. You can use other pages while it runs.",
                "Open Security",
                go_findings,
            ),
            step(
                "On the **Findings** tab, expand a group. **Expired credentials** is a safe one to start with, because an expired credential cannot sign in anyway.",
            ),
            step("Read the **Detail** column to see why each app is listed."),
            step(
                "Use the fix button in the app's row and confirm. Where a row has only **Open**, the decision is yours: it opens the app on the tab where you can make the change.",
            ),
        ],
        check: step_at(
            "Run the audit again. The app should have left that group, and its score should have dropped.",
            "Open Security",
            go_findings,
        ),
    },
    Guide {
        title: "Replace an expiring secret",
        summary: "Find secrets that are about to expire and swap them without an outage.",
        why: "An app can hold two secrets at once, so you can add the new one, switch over, and only then remove the old one.",
        needs: &["app_registrations"],
        changes: Some("Adds a new secret to the app, then removes the old one."),
        steps: &[
            step_at(
                "Open the **Credential expiry** list, which puts the soonest to expire first, and choose **Open** beside the secret.",
                "Open Credential expiry",
                go_credential_expiry,
            ),
            step(
                "On the app's **Credentials** tab, choose **+ New secret**, set a description and an expiry, then **Create**.",
            ),
            step(
                "Choose **Copy to clipboard** before you close the window. The value is shown only once.",
            ),
            step("Put the new secret into whatever signs in as this app, and check that it works."),
            step(
                "Choose **Remove** beside the old secret. Its **Last used** date helps show whether something still relies on it, though that report can lag behind.",
            ),
        ],
        check: step(
            "The old secret is gone from the **Credentials** tab and the workload still signs in. To keep the new secret in Azure Key Vault instead of copying it by hand, use **Rotate into Key Vault…** on the same tab.",
        ),
    },
    Guide {
        title: "Find out who can reach a mailbox or site",
        summary: "Start from the mailbox or site and see which apps can get to it.",
        why: "An app's own page shows what it was granted. These lookups answer the opposite question, such as which apps can read the finance mailbox.",
        needs: &["exchange_rbac", "sharepoint_sites_selected"],
        changes: None,
        steps: &[
            step_at(
                "For a mailbox, enter its address on the **Mailboxes** tab and choose **Check mailbox**. Every app holding a mail permission is tested against it.",
                "Open Mailboxes",
                go_mailboxes,
            ),
            step_at(
                "For a site, choose **Scan sites** on the **Sites** tab, then filter by the site. This lists access granted site by site.",
                "Open Sites",
                go_sites,
            ),
            step(
                "The site list leaves out apps that can reach every site. Find those in the audit, under **Org-wide SharePoint access**.",
            ),
        ],
        check: step_at(
            "To confirm one app against one mailbox or site, enter both in the Permission Tester and choose **Test access**.",
            "Open Permission Tester",
            go_tester,
        ),
    },
    Guide {
        title: "Back up the tenant and preview a restore",
        summary: "Save your app registrations to a file and see what restoring it would do.",
        why: "A backup lets you rebuild your apps in a new tenant. Previewing the restore shows what it can and cannot bring back before you need it.",
        needs: &[],
        changes: None,
        steps: &[
            step_at(
                "Choose **Back up this tenant** and wait for it to finish.",
                "Open Disaster Recovery",
                go_dr,
            ),
            step(
                "Choose **Save backup file…** and keep the file somewhere safe. It holds no secret values, but it does describe your apps in detail.",
            ),
            step(
                "Choose **Load backup file…** and pick the file you just saved. The app shows the restore plan without changing anything.",
            ),
            step(
                "Read the plan, then stop. **Restore into this tenant…** is the button that creates apps, and it asks you to type a word first.",
            ),
        ],
        check: step(
            "The plan lists the apps you expected. A restore creates new secrets, and managed identities have to be recreated in Azure.",
        ),
    },
];

/// Splits guide text into `(is_label, text)` runs, with `{accel_click}`
/// replaced by `accel_click`.
pub fn text_parts(text: &str, accel_click: &str) -> Vec<(bool, String)> {
    text.split("**")
        .enumerate()
        .filter(|(_, part)| !part.is_empty())
        .map(|(i, part)| (i % 2 == 1, part.replace("{accel_click}", accel_click)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_guide_is_complete_and_names_real_capabilities() {
        let titles: HashSet<_> = GUIDES.iter().map(|g| g.title).collect();
        assert_eq!(titles.len(), GUIDES.len(), "guide titles must be unique");
        for g in GUIDES {
            assert!(g.steps.len() >= 3, "{}: too few steps", g.title);
            for key in g.needs {
                assert!(
                    azapptoolkit_core::capabilities::capability(key).is_some(),
                    "{}: unknown capability {key}",
                    g.title
                );
            }
            for s in g.steps.iter().chain([&g.check]) {
                assert!(!s.text.is_empty(), "{}: empty step", g.title);
                assert_eq!(
                    s.text.matches("**").count() % 2,
                    0,
                    "unclosed label mark in {:?}",
                    s.text
                );
            }
        }
    }

    #[test]
    fn labels_and_the_compare_gesture_are_resolved() {
        assert_eq!(
            text_parts("{accel_click} it, then **Next**.", "Ctrl-click"),
            [
                (false, "Ctrl-click it, then ".to_string()),
                (true, "Next".to_string()),
                (false, ".".to_string()),
            ]
        );
    }
}
