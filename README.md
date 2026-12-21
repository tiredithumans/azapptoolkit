# azapptoolkit

> Native desktop app for managing Microsoft Entra ID applications — no
> PowerShell modules, no scripting, no service principal of its own.

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#install)
[![Rust](https://img.shields.io/badge/rust-1.100-orange.svg)](./rust-toolchain.toml)
[![Status: pre-release](https://img.shields.io/badge/status-pre--release-yellow.svg)](./CHANGELOG.md)

Let's face it: managing Azure app registration and service principal permissions is painful. Exchange Graph API application permissions default to org-wide access across *every single mailbox*, and scoping them down is needlessly hard. SharePoint is no better — you grant `Sites.FullControl.All`, scope to `Sites.Selected`, then revoke `Sites.FullControl.All`. We built azapptoolkit to make this work the way it should have from the start.

azapptoolkit signs in to Entra ID directly from your workstation and
talks to Microsoft Graph with your delegated permissions. The only
thing you install on the machine is the installer itself — no Az
PowerShell, no Microsoft Graph PowerShell SDK, no Azure CLI, and no
toolkit-owned service principal storing tokens you cannot audit.

> **🔎 [Try the live demo →](https://tiredithumans.github.io/azapptoolkit/)**
> The full UI with sample data, right in your browser — no install, no
> sign-in. (Read-only: live Graph queries, mutations, and exports are
> disabled in the hosted demo.)

## Table of contents

- [Features](#features)
- [Quick start](#quick-start)
- [Install](#install)
- [Updates](#updates)
- [Requirements](#requirements)
- [First-run configuration](#first-run-configuration)
- [Logs](#logs)
- [Data and privacy](#data-and-privacy)
- [Security](#security)
- [Built with](#built-with)
- [Contributing](#contributing)
- [License](#license)

## Features

New to the app? Open **Guides** in the left navigation for step-by-step walkthroughs of common tasks.

### App registrations

- **Browse** every app registration in the tenant in a virtualized
  list with debounced search.
- **Create, edit, delete** app registrations — sign-in audience,
  description, owners, and required permissions.
- **Authentication settings** — redirect URIs per platform,
  public-client flows, and implicit-grant toggles, mirroring the
  portal's Authentication blade.
- **Expose an API** — manage the Application ID URI, the OAuth2 scopes
  an app exposes (add / edit / disable-then-delete), and its
  pre-authorized client applications.
- **Per-app sign-in activity** and a tenant-wide **inventory export** (CSV /
  JSON) of every app registration.

### Credentials & secrets

- **Rotate credentials** — add or remove client secrets, upload
  certificate credentials (drag-drop PEM or paste base64), and
  bulk-sweep every expired secret across the tenant in one pass.
- **Credential-expiry dashboard** — a tenant-wide view of every app
  registration's client secrets and certificates sorted soonest-to-expire,
  with status filters, an expiring-soon banner, CSV export, and a one-click
  jump into each app's credentials to rotate.
- **Federated identity credentials** — manage workload identity federation
  (GitHub Actions, Kubernetes, …) per app registration: list, add (with
  issuer/subject templates), and remove the OIDC trust relationships that let an
  external workload authenticate as the app with no client secret.
- **Key Vault integration** — store a newly minted client secret
  directly into any Azure Key Vault you have RBAC on, and browse
  existing secret values on demand.

### Permissions, consent & scoping

- **API permissions and admin consent** — pick delegated and
  application permissions, listed live from each API's service
  principal in your tenant (Microsoft APIs and your own app
  registrations), and grant admin consent in one click, with a diff
  view before writing.
- **SharePoint site access (`Sites.Selected`)** — list, grant, and revoke a
  site's per-app permissions, and convert an org-wide `Sites.*` grant to
  site-scoped access.
- **Exchange mailbox scoping (RBAC for Applications)** — restrict an
  app's mailbox access to specific groups via Exchange Online's RBAC
  for Applications (the supported replacement for the deprecated
  Application Access Policies), and migrate an existing policy to
  RBAC in one click with a dry-run preview.
- **Works for foreign-tenant apps too** — an enterprise application whose
  registration lives in another tenant (a consented multi-tenant/OIDC app) has
  no local manifest, but its granted permissions can still be scoped: the
  Enterprise Application detail's Permissions tab carries the same Grant-access
  wizard, and an inline callout flags held org-wide mail/SharePoint access with
  a one-click path into scoping.

### Enterprise apps, service principals & managed identities

- **Enterprise applications** — inspect any service principal (credentials,
  exposed roles & scopes, owners, SAML signing-cert health), see **who has
  access**, grant/revoke access for users and groups, view SCIM **provisioning**
  status, and toggle **My Apps** visibility.
- **Group memberships** — list, add, and remove a service principal's
  security-group memberships (the access model for group-gated APIs such as
  Power BI / Fabric admin settings).
- **SAML single sign-on** — a guided wizard to configure SAML-based SSO and
  customize the attribute & claim mapping (claims-mapping policies). The SSO tab
  also shows each SAML app's signed-request enforcement state, flagging apps that
  accept unsigned (or SHA-1-signed) authentication requests.
- **Managed identities** — discover system- and user-assigned identities, grant
  Graph application permissions, see over-privilege at a glance, and view their
  **Azure RBAC** role assignments across subscriptions (via Azure Resource
  Manager).

### Security & auditing

- **Security audit** — risk-scored dashboard of every app
  registration with per-rule findings (high-risk app/delegated permissions,
  ownerless/single-owner apps, unused apps via sign-in activity, expiring
  credentials, long-unused credentials — each with per-credential
  **Last used** evidence in the Credentials tab — and more), one-click
  **fixes** for safely remediable findings
  (remove expired credentials, scope mailbox/SharePoint access, remove
  redundant permissions), **scope-aware risk** (a mail permission confined via
  Exchange RBAC scores below an org-wide one), facet filters, CSV/JSON/HTML
  export, adaptive throttling on 429s, and cancellable scans. Also covers
  **principals without a local app registration** — foreign-tenant enterprise
  apps and managed identities holding Graph application grants — with fixes
  that route to the SP-native scoping paths. It also folds in Microsoft's own
  security view: the **Identity Protection risky-service-principal report**
  (on-demand, via `IdentityRiskyServicePrincipal.Read.All`, needs Entra ID
  **Workload Identities premium**) flags principals reported as risky or
  compromised — even ones with no enumerable grants, like managed identities.
- **Consent & application-permission audits** — tenant-wide views of every
  delegated (OAuth2) consent grant and every application permission apps hold
  on Microsoft Graph / Exchange / SharePoint, with high-risk highlighting,
  filters, CSV export, and a jump to the granting app. The grants view is headed
  by the **tenant consent posture** — whether users can grant delegated
  permissions to themselves and whether the admin consent workflow is on
  (read-only, on the existing `Policy.Read.All` token; silent when unknown).
- **Observed Graph activity** — compare an app's *granted* permissions with the
  Graph calls it *actually makes* (`MicrosoftGraphActivityLogs` via Azure
  Monitor Log Analytics) to spot grants that nothing uses.
- **Conditional Access visibility** — see which Conditional Access policies
  target an application — as a resource or as a client (its service principal /
  workload identities) — and honour its exclusions on either axis (on-demand,
  via `Policy.Read.All`).
- **App-management policy visibility** — show the tenant's secret-lifetime
  restrictions (the default policy plus any per-app override) on the Credentials
  tab and the Home security-posture card, mark valid secrets that exceed the cap
  "Over cap", and warn before a secret add whose lifetime the policy would
  reject (on-demand, via the same `Policy.Read.All` token; no license tier needed).
- **Activity log** — recent directory activity / change log for an app, from the
  Entra audit logs (on-demand, via `AuditLog.Read.All`).

### Access testing & resource lookups

- **Permission tester** — answer "can this identity reach that resource": pick
  any service principal (app registration, enterprise app, or managed identity)
  and test whether it actually reaches a specific Exchange mailbox or SharePoint
  site, exercising the same live primitives the grant flows use.
- **Resource Access reverse lookups** — pick a resource and see which
  applications can reach it: a tenant-wide **site sweep** indexes every
  per-site `Sites.Selected` grant (filter by app for "which sites can this app
  reach?" — the lookup Graph doesn't offer), and a **mailbox check** probes
  every mail-capable app against one mailbox via Exchange's authoritative
  authorization test. Coverage is reported honestly — a partial scan says so.

### App experience & operator tools

- **Command bar & home dashboard** — the top-bar search bar jumps to any app,
  GUID or page (Cmd/Ctrl-K focuses it); a sign-in landing page
  summarizing credential health and security posture. Saved filter views pin
  your favorite facet+search combinations.
- **Readiness checklist** — a live page showing which directory / Azure /
  Exchange roles and delegated consents the signed-in operator holds versus
  what each feature needs, with in-context "requires role" labels and
  actionable 403 hints throughout the app.
- **Cache diagnostics** — inspect hit/miss counters per cache, clear
  individual caches, or disable caching entirely for debugging.
- **Disaster recovery** — back up app registrations to a portable JSON
  manifest (no secret values), preview a restore as a dry-run plan, and
  restore into a tenant; regenerated credentials are shown once and managed
  identities come back as runbook items. See
  [backup-and-restore.md](docs/architecture/backup-and-restore.md).
- **SSO certificate board** — every SAML signing certificate in the tenant
  by expiry, with bulk staging of replacements (Security tab).
- **Settings** — per-tenant defaults (scope and group naming, Key Vault
  bindings) and the Tenant connection page showing where the client and
  tenant IDs come from.
- **Session restore** — a signed-in session is restored at launch from the
  OS keyring instead of asking you to sign in again.
- **Accessibility** — full keyboard operation (press `?` for shortcuts),
  labelled controls and ARIA state throughout; see
  [ACCESSIBILITY.md](docs/ACCESSIBILITY.md) for the commitments and known gaps.

## Quick start

1. Download the latest Windows installer from the
   [Releases page](https://github.com/tiredithumans/azapptoolkit/releases).
   Most users want the **NSIS `-setup.exe`** — see [Install](#install) for
   when to choose the MSI instead.
2. Create a single-tenant app registration in your directory. On first
   launch azapptoolkit prompts for its **Application (client) ID** and
   **Tenant ID** and saves them locally (or set `AZAPPTOOLKIT_CLIENT_ID` +
   `AZAPPTOOLKIT_TENANT_ID` as user environment variables instead). See
   [First-run configuration](#first-run-configuration) for the exact
   permissions to consent.
3. Launch azapptoolkit. The first run opens your browser for the
   Entra sign-in once; after that, the OS keyring stores your refresh
   token and the app reconnects silently.

## Install

Download the latest package for your platform from the
[Releases page](https://github.com/tiredithumans/azapptoolkit/releases).
Builds are published for **Windows, macOS, and Linux**.

### Windows

Two formats are published, for two different audiences. **Pick one and
stick with it** — installing one type and later updating with the other
leaves two conflicting entries in Windows (see [Updates](#updates)):

- **`azapptoolkit_<version>_x64-setup.exe`** — lightweight NSIS
  installer. Per-user install, no admin rights, and **updates in place**
  (on your confirmation — see [Updates](#updates)). The right choice for
  individual users and testers — pick this one unless you specifically
  need the MSI.
- **`azapptoolkit_<version>_x64_en-US.msi`** — classic Windows Installer
  for **enterprise rollout** via SCCM, Intune, or Group Policy. The
  in-app auto-updater does **not** manage MSI installs (it ships only the
  NSIS payload): the app detects an MSI install and never offers an
  in-app update, so deploy new versions through your management tooling.
  Disabling update checks as well is optional (see [Opting out](#opting-out)).

The Edge WebView2 runtime is the only external dependency, and it ships
with current Windows 10/11 — so on those machines installation and first
launch need no internet. On an older machine that lacks it, the installer
downloads WebView2 from Microsoft during setup. After install, the only
runtime azapptoolkit depends on is Windows itself plus that WebView2
runtime.

### macOS (Apple Silicon)

Download **`azapptoolkit_<version>_aarch64.dmg`**, open it, and drag the
app to Applications. The builds are **not yet notarized by Apple**, so on
first launch Gatekeeper blocks the app ("can't be opened because Apple
cannot check it for malicious software"). Clear it once, either way:

- **Right-click → Open** in Finder, then confirm **Open** in the dialog; or
- run `xattr -dr com.apple.quarantine "/Applications/azapptoolkit.app"`.

After that it launches normally and **updates in place** like the Windows
NSIS build. Because the build is unsigned, macOS asks for keychain access
again after each update ("azapptoolkit wants to use your confidential
information stored in 'azapptoolkit'") — choose **Always Allow**. If you
click **Deny**, or the prompt is missed, the relaunch lands on the sign-in
card: that is this prompt, not a revoked session. Apple Silicon (M-series)
only for now; Intel builds aren't published yet.

### Linux (x86_64)

Two formats:

- **`azapptoolkit_<version>_amd64.AppImage`** — portable; `chmod +x` it
  and run. This is the format the in-app **auto-updater** manages.
- **`azapptoolkit_<version>_amd64.deb`** — for Debian/Ubuntu and
  derivatives (`sudo apt install ./azapptoolkit_<version>_amd64.deb`);
  updated by apt, not the in-app updater.

Both need **glibc 2.35 or newer** — Ubuntu 22.04, Debian 12 or newer;
RHEL 9 (glibc 2.34) is not supported. Both also need a WebKitGTK runtime
(`libwebkit2gtk-4.1`), present on most modern desktops and pulled in
automatically by the `.deb`, and a running Secret Service (GNOME Keyring
or KWallet) to keep your sign-in — see
[First-run configuration](#first-run-configuration).

## Updates

The in-app updater manages the **NSIS (`-setup.exe`) install** on
Windows, the **`.app`** on macOS, and the **`.AppImage`** on Linux (the
MSI and `.deb` are not auto-updated — manage those through your packaging
tooling; the app detects these installs and never offers the in-app update,
and the account menu says who manages updates instead). On launch,
azapptoolkit checks the configured release endpoint for a newer signed
build for your platform.

**Updating is always your choice — nothing installs in the background.**
If an update is available you get a notification; opening it shows the new
version's changelog, and the update downloads and installs only when you
select **Update & restart**. The app then relaunches into the new version.
You can also check on demand from the account menu ("Check for updates"),
which shows the same changelog screen — or tells you you're already
current.

Update payloads are verified against a public key baked into the build at
release time — a payload that fails signature verification is rejected
before any bytes touch disk. A failed update check or install never blocks
the app; it is logged (see [Logs](#logs)) and retried on a later launch.
A download that receives nothing for a minute is abandoned rather than left
hanging. When an update fails its signature check or fails to install, the
changelog screen says so, turns **Update & restart** off (a retry would fail
the same way) and points you at the
[Releases page](https://github.com/tiredithumans/azapptoolkit/releases) to
install the new version by hand, with the log folder to look in.

On macOS, expect a keychain-access prompt on the first launch after each
update (the build is unsigned) — choose **Always Allow**; see
[macOS](#macos-apple-silicon).

> **MSI installs:** the updater only ever ships the NSIS payload, so the
> app detects an MSI install and never offers it — the account menu reads
> "Updates managed by your MSI deployment" instead. Push new versions
> through your management tooling. The opt-out below is no longer needed for
> that; it stays available for fleets that want no update checks at all.

### Opting out

Update *checking* is on by default (installing always needs your
confirmation). To stop the checks entirely, there are two ways:

- **Environment variable** — set `AZAPPTOOLKIT_AUTO_UPDATE=0` (also
  accepts `false` / `off` / `no`) in the user or machine environment
  before launching the app. Useful for CI runners and for MDM/Group
  Policy deployments that wrap the launcher. On macOS an app opened from
  Finder or the Dock doesn't inherit shell environment variables, so use the
  settings file there.
- **Settings file** — drop a JSON file at the platform's app-data
  folder:
  - Windows: `%APPDATA%\azapptoolkit\settings.json`
  - macOS: `~/Library/Application Support/azapptoolkit/settings.json`
  - Linux: `~/.local/share/azapptoolkit/settings.json`

  ```json
  { "auto_update": false }
  ```

The env var takes precedence over the settings file when both are
present. With auto-update disabled the app makes no network calls to
the updater endpoint at any point in the session.

If `settings.json` can't be read — a typo from a hand edit, say — the app
starts without it, so the opt-out (and the IDs and tenant defaults saved
there) are not in effect until it is fixed. The sign-in and configuration
screens say so, naming the file and the line and column where it broke;
saving settings is refused rather than writing over the file.

## Requirements

- Windows 10 or newer (primary target), macOS on Apple Silicon, or a
  x86_64 Linux desktop with glibc 2.35 or newer (Ubuntu 22.04, Debian 12
  or newer), WebKitGTK and a Secret Service provider (GNOME Keyring or
  KWallet) running in the desktop session — installers for all three
  are on the [Releases page](https://github.com/tiredithumans/azapptoolkit/releases).
- A Microsoft Entra ID account with at least the
  `Application Administrator` role, or the equivalent delegated
  consent for the permissions listed below.
- Outbound network access (at runtime) to
  `login.microsoftonline.com`, `graph.microsoft.com`, and — only when
  you use those features — `*.vault.azure.net` for Key Vault,
  `outlook.office365.com` for Exchange mailbox scoping,
  `management.azure.com` for a managed identity's Azure RBAC roles, and
  `api.loganalytics.azure.com` for observed Graph activity (usage
  analysis). Update checks and downloads reach `github.com` and
  `objects.githubusercontent.com` (turn them off as described under
  [Opting out](#opting-out)).
- **Behind a proxy:** the app's own traffic honours `HTTPS_PROXY`,
  `HTTP_PROXY` and `NO_PROXY`; PAC files are not evaluated. Sign-in
  finishes on a browser redirect to `127.0.0.1`, so the browser must not
  send loopback addresses through the proxy.
- **TLS inspection:** certificates are checked against the operating
  system's trust store, so an inspecting proxy works once its root CA is
  installed there; no separate bundle is needed.

## First-run configuration

azapptoolkit talks to Microsoft Graph as a **public client** scoped
to **one Entra tenant**. It needs a single-tenant app registration in
your own directory to drive the PKCE sign-in; sign-in attempts from
accounts outside that tenant are rejected at the Entra endpoint. Your
tenant's Entra admin creates the registration once and every
workstation reuses the same client id and tenant id.

1. In the Azure portal, create a new App Registration:
   - Supported account types: **Accounts in this organizational directory only (Single tenant)**.
   - Redirect URI: **Public client / native** → `http://127.0.0.1`.
     (The app binds a loopback listener on `127.0.0.1` with an
     OS-assigned port; Entra matches the loopback host and ignores
     the port.)
2. On the Authentication blade, set **Allow public client flows** to
   **Yes**.
3. Under **API permissions → Add a permission**, add the delegated
   permissions the [Permissions](#permissions) table below marks as required,
   plus the optional ones for the features you will use, then have an admin
   click **Grant admin consent** for the tenant. A feature whose permission you
   leave out asks for consent when someone first uses it.
4. Copy the **Application (client) ID** and **Tenant ID** and hand them to
   azapptoolkit — see
   [Providing the client and tenant IDs](#providing-the-client-and-tenant-ids).

On first launch, azapptoolkit opens a loopback listener, pops your default
browser for the Entra sign-in, and persists the resulting refresh token in the
OS keyring (Windows Credential Manager / macOS Keychain / the Secret Service on
Linux). Access tokens are refreshed lazily and never written to disk.

On Linux a Secret Service provider — GNOME Keyring or KWallet, running in
your desktop session over D-Bus — is required. Without one, sign-in
completes in the browser and then fails with "no OS credential store is
available". Headless/SSH sessions, WSLg and minimal window managers often
lack one; start a provider (e.g. `gnome-keyring-daemon`) in the session,
then restart azapptoolkit.

### Permissions

Only `Directory.Read.All` is requested at sign-in; every other scope is
consented **incrementally** the first time you use the feature that needs it.
So a browse-only session never carries write or premium scopes, and a tenant
that hasn't consented to an optional permission can still sign in and use
everything else — that feature just shows an "unavailable" notice with a
one-click **Grant consent** prompt.

| Resource | Permission | What it unlocks | Required? |
|---|---|---|---|
| Graph | `Directory.Read.All` | Every read in the app — app registrations, enterprise apps, managed identities, owners, app-role & OAuth2 grants, org info, user/group search (the only read-only Graph scope that can read `/oauth2PermissionGrants`) | **Required** — at sign-in |
| Graph | `Application.ReadWrite.All` | Create / edit / delete app registrations & service principals; manage credentials and owners | **Required for edits** — on first write |
| Graph | `AppRoleAssignment.ReadWrite.All` | Grant / revoke application permissions and user/group access assignments | **Required for edits** — on first write |
| Graph | `DelegatedPermissionGrant.ReadWrite.All` | Grant / revoke delegated (OAuth2) permission grants | **Required for edits** — on first write |
| Graph | `AuditLog.Read.All` | **Activity** tab (directory change log), **unused-app** detection in the security audit (the sign-in report also needs Entra ID **P1/P2**), and the per-credential **Last used** column + unused-credential advisory (the beta `appCredentialSignInActivities` report is served in the **Global cloud only**; elsewhere the feature quietly stays off) | Optional |
| Graph | `Policy.Read.All` | **Conditional Access** tab — which CA policies target an app (an Entra ID **P1/P2** feature) — the **app-management policies** read behind the Credentials-tab lifetime markers and the pre-add lifetime warning, and the tenant **consent-posture** pair (`authorizationPolicy` + `adminConsentRequestPolicy`) shown above the delegated grants (any plan) | Optional |
| Graph | `IdentityRiskyServicePrincipal.Read.All` | **Risky-service-principal** signal in the security audit (Identity Protection `atRisk`/`confirmedCompromised`; also needs Entra ID **Workload Identities premium**, and the audit skips the check without it) | Optional |
| Graph | `Policy.ReadWrite.ApplicationConfiguration` + `Application.ReadWrite.All` (one token) | **Claims-mapping** policies — SAML attribute & claim customization in the SSO wizard and the enterprise-app SSO tab (assigning and listing a policy on a service principal needs both) | Optional |
| Graph | `GroupMember.ReadWrite.All` + `Application.ReadWrite.All` | **Group memberships** — add/remove a service principal in security groups (the access model for group-gated APIs like Power BI / Fabric) | Optional |
| Graph | `Policy.Read.All` + `Policy.ReadWrite.ConditionalAccess` (one token) | **Network lock** on the Conditional Access tab — create, turn on and remove the one Conditional Access policy that limits an app's sign-ins to named locations, and add an IP named location (also needs Entra **Workload ID Premium**, and the Conditional Access Administrator, Security Administrator or Global Administrator role). Asked for only when you use the lock | Optional |
| Graph | `RoleManagement.ReadWrite.Directory` + `AdministrativeUnit.ReadWrite.All` + `Application.ReadWrite.All` + `AppRoleAssignment.ReadWrite.All` (one token) | **Admin units** in the Grant access wizard — limit an app's user, group or device writes to one admin unit by giving it an admin role there, create an admin unit by rule, and remove such a role. This also needs the Privileged Role Administrator or Global Administrator role, and with either the first of these can assign **any** Entra role. Asked for only when you do one of these; leave the first two out if nobody will | Optional |
| Graph | `Synchronization.Read.All` | SCIM **provisioning** job status on enterprise apps (needs Entra ID **P1/P2**) | Optional |
| Graph | `Sites.FullControl.All` | SharePoint **Sites.Selected** — list / grant / revoke a site's per-app permissions (SharePoint site access section on the Permissions tab) | Optional |
| Office 365 Exchange Online | `Exchange.Manage` | **Exchange mailbox scoping** (RBAC for Applications) — confine an app's mailbox access to specific groups | Optional |
| Azure Key Vault | `user_impersonation` | Store a new client secret into, or browse secrets from, an Azure **Key Vault** | Optional |
| Azure Service Management | `user_impersonation` | View a managed identity's **Azure RBAC** role assignments across subscriptions | Optional |
| Log Analytics API | `Data.Read` | **Observed Graph activity** — granted-vs-used analysis from `MicrosoftGraphActivityLogs` (also needs Entra diagnostic settings exporting to a Log Analytics workspace, and Log Analytics Reader on it) | Optional |

Everything marked *Optional* needs **admin consent** but is acquired only on
first use, never at sign-in. The Key Vault, Azure Service Management, and
Log Analytics tokens are requested at runtime as `…/.default` (whatever
delegated permission you've consented to for that resource) — you still add
`user_impersonation` / `Data.Read` under *API permissions*.

The sign-in flow also requests the OpenID Connect protocol scopes
`openid`, `profile`, and `offline_access` (for the ID token and a
refresh token). These are built-in v2.0 endpoint scopes, not
resource permissions — you do **not** need to add them under
*API permissions*, and there's no corresponding configuration on
the Enterprise Application side. The admin-consent click on the
Graph permissions above covers them automatically.

**A few features also need the signed-in *user* to hold a role** — their own
rights, separate from the app-registration permissions above:
- **Key Vault** — `Key Vault Secrets User` or `Key Vault Secrets Officer` RBAC
  on the target vaults (the vaults must be in RBAC permission mode).
- **Exchange mailbox scoping** — an Exchange Online **Role Management** RBAC
  role (held by the **Organization Management** role group; the Entra
  **Exchange Administrator** role grants it, but only once **active** — not
  merely PIM-*eligible* — and after it propagates to Exchange). A
  not-yet-effective role shows as a *"forbidden (403)"* banner or a Scope
  column stuck on **Unknown**; see the troubleshooting note in
  [`docs/operator-rbac/OPERATOR-ROLES.md`](docs/operator-rbac/OPERATOR-ROLES.md#3-exchange-online--built-in-exchange-administrator).
- **Managed-identity Azure RBAC** — at least one readable Azure subscription
  to *view* role assignments; *assigning* a role to a managed identity
  additionally needs a higher Azure role such as **User Access Administrator**.

### Providing the client and tenant IDs

From the registration's Overview page, copy the **Application (client) ID**.
From Azure → Microsoft Entra ID → Overview, copy the **Tenant ID**. Then give
them to azapptoolkit one of three ways:

- **In-app (simplest — recommended for a downloaded release).** Launch
  azapptoolkit. On first run, before any sign-in, it shows a **Configure
  your tenant** screen: paste the two IDs and select **Save & restart**.
  They're stored in your per-user `settings.json` (see [Logs](#logs) for the
  folder) and reused on every later launch — no environment variables
  needed.
- **Environment variables.** Set both before launching (useful for MDM /
  automation; these override the saved values):

  ```powershell
  [Environment]::SetEnvironmentVariable('AZAPPTOOLKIT_CLIENT_ID','<client-guid>','User')
  [Environment]::SetEnvironmentVariable('AZAPPTOOLKIT_TENANT_ID','<tenant-guid>','User')
  ```
- **Baked into a team build.** If you're an admin packaging a build for a
  whole team, copy `.env.example` to `.env` at the repo root, fill in the
  two GUIDs, and run `just build-windows` (or `just build-macos` /
  `just build-linux` on those hosts). The values are baked into the
  installer at compile time (see `apps/desktop/src-tauri/build.rs`), so
  recipients install and launch with no per-workstation configuration (the
  setup screen is skipped). See [docs/DEVELOPMENT.md](./docs/DEVELOPMENT.md).

  > **A team build must not take in-app updates.** The in-app updater
  > installs the *public* release, which has no baked IDs or cloud: after
  > it, the app shows the **Configure your tenant** screen (and signs in to
  > the commercial cloud). Hand out the MSI (Windows) or `.deb` (Linux) —
  > the in-app updater never touches those — or turn updates off for the
  > team (see [Opting out](#opting-out)): `"auto_update": false` in
  > `settings.json`, which is the route on macOS (an app opened from Finder
  > or the Dock doesn't see shell environment variables), or on Windows and
  > Linux `AZAPPTOOLKIT_AUTO_UPDATE=0`.

The resolution order is **environment variable → in-app `settings.json` →
baked-in value → unset**; while unset, sign-in can't succeed and the
configuration screen is shown.

**Sovereign / national clouds.** The app targets the commercial cloud by
default. To use a tenant in US Gov (GCC High), US Gov DoD, or Azure China
(21Vianet), set `AZAPPTOOLKIT_CLOUD` to `usgov`, `usgovdod`, or `china`
respectively (unset or `commercial` for the global cloud). A team build can
bake it in instead, by adding `AZAPPTOOLKIT_CLOUD` to `.env` before building
(the order is environment variable → baked-in value → commercial). This
switches the Entra login, Microsoft Graph, Exchange Online, Key Vault, ARM and
Log Analytics endpoints, and the SSO wizard's application template and
app-owner URLs, to that cloud's hosts. The app registration must be created in
the matching national-cloud admin center. The sign-in card names the cloud it
will sign in to; a value the app doesn't recognise is ignored (the next layer,
or commercial, is used), and the card says so and lists the valid values. A
team build whose `.env` names an unknown cloud also gets a build warning.

## Logs

Each day's log is a file named `azapptoolkit.YYYY-MM-DD.log`, in:

- Windows: `%LOCALAPPDATA%\azapptoolkit\logs\` (earlier versions wrote to `%APPDATA%\azapptoolkit\logs\`, which can be deleted)
- macOS: `~/Library/Application Support/azapptoolkit/logs/`
- Linux: `~/.local/share/azapptoolkit/logs/`

Settings → Tenant connection shows this folder and your `settings.json`, each
with a **Copy** button. Both also show under a failed sign-in, under a save
that fails on the **Configure your tenant** screen, and in the warning about a
`settings.json` the app couldn't read; an update that fails in a way **Update
& restart** can't retry shows the log folder.

The newest 14 files (about two weeks) are kept and older ones are deleted. Each line names the component that wrote it, and a backend crash (panic) is written to the same file with a backtrace. The first lines of each run record the app version, OS, architecture, cloud and tenant. On macOS and Linux the folder is readable by your account only. If the folder can't be written, the app still starts and logs to the console instead.

Increase verbosity with `RUST_LOG=debug` (or the narrower `EnvFilter` syntax, for example `azapptoolkit_graph=trace`, or `azapptoolkit::cache=debug` for cache hits and misses).

## Data and privacy

- No secret value is ever written to disk by azapptoolkit. Newly
  created client secrets are shown once, copyable to clipboard, and
  optionally pushed to Key Vault over TLS.
- Refresh tokens live in the OS keyring only; access tokens stay in
  memory and are zeroized on drop.
- Telemetry: **none**. azapptoolkit makes no network calls beyond
  Entra ID, Microsoft Graph, Azure Key Vault, Exchange Online, Azure
  Resource Manager, Azure Monitor Log Analytics, and the configured
  updater endpoint (the sovereign-cloud equivalents of those hosts
  when `AZAPPTOOLKIT_CLOUD` is set).

## Security

If you find a vulnerability, please **do not** open a public issue.
Instead, email the maintainer or use GitHub's
[private security advisory](https://github.com/tiredithumans/azapptoolkit/security/advisories/new)
flow so a fix can ship before the issue is disclosed.

Defensive choices worth knowing:

- OAuth uses PKCE plus a state CSRF parameter, on a loopback redirect
  bound to `127.0.0.1`.
- The app's HTTPS connections prefer TLS 1.3 with hybrid post-quantum
  key exchange (X25519MLKEM768), and fall back to the best the server
  or an inspecting proxy supports, never below TLS 1.2.
- Bearer tokens are scoped to the resource (Graph / Key Vault /
  Exchange) and never sent to a `nextLink` that points at a different
  origin.
- Write scopes are consented incrementally — a session that only
  reads never holds tokens that can mutate.
- `cargo-audit` runs on every PR and on a weekly schedule.

## Built with

- [Rust](https://www.rust-lang.org/) (workspace, MSRV 1.100)
- [Tauri 2](https://tauri.app) for the desktop shell
- [Leptos](https://leptos.dev) for the WASM frontend
- [reqwest](https://github.com/seanmonstar/reqwest) /
  [rustls](https://github.com/rustls/rustls) for HTTPS
- [oauth2](https://github.com/ramosbugs/oauth2-rs) and the OS keyring via
  [`keyring_core`](https://crates.io/crates/keyring_core) with the
  platform-native stores (Secret Service over zbus on Linux)

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for how to get set up, the
working agreements, and the pre-PR checklist; build, testing, packaging,
and release-signing details are in
[docs/DEVELOPMENT.md](./docs/DEVELOPMENT.md). Issues and pull requests
are welcome — please open an issue first to discuss non-trivial changes.
By participating you agree to the
[Code of Conduct](./CODE_OF_CONDUCT.md).

## License

Licensed under either of

- Apache License, Version 2.0
  ([LICENSE-APACHE](./LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license
  ([LICENSE-MIT](./LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.

© TiredITHumans
