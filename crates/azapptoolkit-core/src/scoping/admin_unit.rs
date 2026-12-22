//! Admin-unit scoping (C1): a tenant-wide directory-write permission replaced
//! by the matching Microsoft Entra admin role assigned at administrative-unit
//! scope.
//!
//! Sources (verified 2026-11-25): Microsoft Entra built-in roles
//! (`learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference`)
//! and "Assign Microsoft Entra roles with administrative unit scope"
//! (`…/admin-units-assign-roles`). A service principal can hold these roles at
//! admin-unit scope, but uses them only if it can also read the objects
//! tenant-wide; directory reads can't be limited to an admin unit.

use super::MICROSOFT_GRAPH_APP_ID;

/// What an admin unit must contain for a mapping's role to reach anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminUnitMemberKind {
    User,
    Group,
    Device,
}

/// One tenant-wide Microsoft Graph write permission and the admin role that
/// replaces it at admin-unit scope.
#[derive(Debug)]
pub struct DirectoryWriteMapping {
    /// The Microsoft Graph application permission it replaces.
    pub permission: &'static str,
    pub role_name: &'static str,
    pub role_template_id: &'static str,
    /// The tenant-wide read the role needs to be usable.
    pub read_permission: &'static str,
    pub member_kind: AdminUnitMemberKind,
    /// What the role allows that the permission doesn't (shown before the
    /// operator confirms).
    pub also_allows: &'static [&'static str],
    /// What the app can no longer do once the tenant-wide permission goes.
    pub no_longer: &'static [&'static str],
    /// Tenant-scope roles beyond itself, Global Administrator and Privileged
    /// Role Administrator whose writes reach the same objects: `(template
    /// id, name)`.
    pub covered_by: &'static [(&'static str, &'static str)],
}

/// Global Administrator: covers every mapping at tenant scope.
pub const GLOBAL_ADMIN_ROLE_TEMPLATE_ID: &str = "62e90394-69f5-4237-9190-012177145e10";

/// The curated table: one row per permission, Microsoft Graph only.
pub const DIRECTORY_WRITE_MAPPINGS: &[DirectoryWriteMapping] = &[
    DirectoryWriteMapping {
        permission: "User.ReadWrite.All",
        role_name: "User Administrator",
        role_template_id: "fe930be7-5e62-47db-91af-98c3a49a38b1",
        read_permission: "User.Read.All",
        member_kind: AdminUnitMemberKind::User,
        also_allows: &[
            "Reset the passwords of users in the unit (not admins')",
            "Disable and enable users in the unit, and sign them out",
            "Create and manage groups in the unit",
        ],
        no_longer: &[
            "Change users outside the unit",
            "Change users who hold admin roles",
            "Change users' profile photos",
            "Create new users, unless Microsoft allows it at admin-unit scope (it doesn't document this)",
        ],
        covered_by: &[],
    },
    DirectoryWriteMapping {
        permission: "Group.ReadWrite.All",
        role_name: "Groups Administrator",
        role_template_id: "fdd7a751-b60b-444a-984c-02652fe8fa1c",
        read_permission: "Group.Read.All",
        member_kind: AdminUnitMemberKind::Group,
        also_allows: &[
            "Restore and permanently delete groups in the unit",
            "Assign licences to groups in the unit",
        ],
        no_longer: &[
            "Change groups outside the unit",
            "Change role-assignable groups",
            "Read and write group conversations, posts and calendars (Group.ReadWrite.All allows these; the role doesn't, even inside the unit)",
        ],
        // A tenant-wide User Administrator writes every group.
        covered_by: &[("fe930be7-5e62-47db-91af-98c3a49a38b1", "User Administrator")],
    },
    DirectoryWriteMapping {
        permission: "Device.ReadWrite.All",
        role_name: "Cloud Device Administrator",
        role_template_id: "7698a772-787b-4ac8-901f-60d6b08affd2",
        read_permission: "Device.Read.All",
        member_kind: AdminUnitMemberKind::Device,
        also_allows: &[
            "Read the BitLocker recovery keys of devices in the unit",
            "Read the backed-up local administrator passwords of devices in the unit",
            "Restore and permanently delete devices in the unit",
        ],
        no_longer: &[
            "Change devices outside the unit",
            "Change device properties other than enabling, disabling and deleting",
        ],
        covered_by: &[],
    },
];

/// Whether `resource_app_id` is Microsoft Graph's appId, in any case (a
/// hand-edited manifest may carry it upper-case).
fn is_graph(resource_app_id: Option<&str>) -> bool {
    resource_app_id.is_some_and(|r| r.eq_ignore_ascii_case(MICROSOFT_GRAPH_APP_ID))
}

/// The mapping for `value` on `resource_app_id` (Microsoft Graph only).
pub fn directory_write_mapping(
    resource_app_id: Option<&str>,
    value: &str,
) -> Option<&'static DirectoryWriteMapping> {
    if !is_graph(resource_app_id) {
        return None;
    }
    DIRECTORY_WRITE_MAPPINGS
        .iter()
        .find(|m| m.permission == value)
}

/// The positive gate for the mechanism: a tenant-wide directory write this
/// toolkit can limit to an admin unit.
pub fn is_scopable_directory_write_resource_permission(
    resource_app_id: Option<&str>,
    value: &str,
) -> bool {
    directory_write_mapping(resource_app_id, value).is_some()
}

/// Whether holding `value` on `resource_app_id` gives `mapping`'s role the
/// tenant-wide read it needs: its own read, or `Directory.Read(Write).All`.
pub fn satisfies_tenant_read(
    mapping: &DirectoryWriteMapping,
    resource_app_id: Option<&str>,
    value: &str,
) -> bool {
    is_graph(resource_app_id)
        && (value == mapping.read_permission
            || value == "Directory.Read.All"
            || value == "Directory.ReadWrite.All")
}

/// Privileged Role Administrator.
pub const PRIVILEGED_ROLE_ADMIN_ROLE_TEMPLATE_ID: &str = "e8611ab8-c189-46e8-94e1-60213ab1f814";
const PRIVILEGED_ROLE_ADMIN_NAME: &str = "Privileged Role Administrator";

/// The name of the tenant-scope role `held_role_template_id` if it voids
/// `mapping`'s unit limit: the same role, Global Administrator, Privileged
/// Role Administrator (it can assign itself any role), or one of the
/// mapping's `covered_by` roles. Private: a caller that names what covers takes
/// every holding, permissions included, from [`covering_names`].
fn covering_role_name(
    mapping: &DirectoryWriteMapping,
    held_role_template_id: &str,
) -> Option<&'static str> {
    let held = held_role_template_id;
    if held.eq_ignore_ascii_case(mapping.role_template_id) {
        Some(mapping.role_name)
    } else if held.eq_ignore_ascii_case(GLOBAL_ADMIN_ROLE_TEMPLATE_ID) {
        Some("Global Administrator")
    } else if held.eq_ignore_ascii_case(PRIVILEGED_ROLE_ADMIN_ROLE_TEMPLATE_ID) {
        Some(PRIVILEGED_ROLE_ADMIN_NAME)
    } else {
        mapping
            .covered_by
            .iter()
            .find(|(id, _)| held.eq_ignore_ascii_case(id))
            .map(|(_, name)| *name)
    }
}

/// The Microsoft Graph permission that writes every user, group and device as
/// it is.
const DIRECTORY_WRITE_ALL: &str = "Directory.ReadWrite.All";

/// The Microsoft Graph permissions an app can use on itself: assign itself any
/// directory role, or any application permission, the tenant-wide write
/// included. They void a limit for the reason Privileged Role Administrator
/// does.
const SELF_GRANT_PERMISSIONS: [&str; 2] = [
    "RoleManagement.ReadWrite.Directory",
    "AppRoleAssignment.ReadWrite.All",
];

/// Whether holding `value` on `resource_app_id` (Microsoft Graph only) voids
/// any unit limit: it writes the whole directory anyway, or it lets the app
/// give itself the tenant-wide write back.
pub fn covering_permission(resource_app_id: Option<&str>, value: &str) -> bool {
    is_graph(resource_app_id)
        && (value == DIRECTORY_WRITE_ALL || SELF_GRANT_PERMISSIONS.contains(&value))
}

/// Everything a principal holds tenant-wide that voids `mapping`'s unit limit,
/// by name and each once: the covering roles among `tenant_roles` (template
/// ids held at tenant scope), then the covering permissions among
/// `graph_values` (its Microsoft Graph application permissions). All of them,
/// not the first: removing one makes no limit real while another is left.
pub fn covering_names<'a>(
    mapping: &DirectoryWriteMapping,
    tenant_roles: impl IntoIterator<Item = &'a str>,
    graph_values: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    let roles = tenant_roles
        .into_iter()
        .filter_map(|id| covering_role_name(mapping, id));
    let permissions = graph_values
        .into_iter()
        .filter(|v| covering_permission(Some(MICROSOFT_GRAPH_APP_ID), v));
    let mut names: Vec<&'a str> = Vec::new();
    for name in roles.chain(permissions) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// What holding `covering` (from [`covering_names`]) tenant-wide does to a unit
/// limit, for a line that names the app or its role first: "also holds X
/// tenant-wide, so …". `None` when nothing covers. A limit that is void only
/// because the app can lift it is never described as writes that already reach
/// everyone.
pub fn covering_note<S: AsRef<str>>(covering: &[S]) -> Option<String> {
    if covering.is_empty() {
        return None;
    }
    let names: Vec<&str> = covering.iter().map(AsRef::as_ref).collect();
    let only_self_grants = names
        .iter()
        .all(|n| *n == PRIVILEGED_ROLE_ADMIN_NAME || SELF_GRANT_PERMISSIONS.contains(n));
    Some(format!(
        "also holds {} tenant-wide, so {}",
        names.join(", "),
        if only_self_grants {
            "it can give itself tenant-wide write access again"
        } else {
            "its writes still reach everyone"
        }
    ))
}

/// [`covering_note`] as the warning a run that set the limit ends with, naming
/// everything that has to go before the limit is real.
pub fn covering_warning<S: AsRef<str>>(covering: &[S]) -> Option<String> {
    covering_note(covering).map(|note| {
        format!(
            "The app {note}. Remove {} to make the limit real.",
            if covering.len() == 1 { "it" } else { "them" }
        )
    })
}

/// Whether a tenant-scope assignment of `held_role_template_id` voids a unit
/// limit for `mapping`.
pub fn covers_tenant_wide(mapping: &DirectoryWriteMapping, held_role_template_id: &str) -> bool {
    covering_role_name(mapping, held_role_template_id).is_some()
}

/// The user attributes the create-by-rule builder offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserRuleAttribute {
    Department,
    CompanyName,
    OfficeLocation,
    Country,
    JobTitle,
}

impl UserRuleAttribute {
    pub const ALL: [UserRuleAttribute; 5] = [
        UserRuleAttribute::Department,
        UserRuleAttribute::CompanyName,
        UserRuleAttribute::OfficeLocation,
        UserRuleAttribute::Country,
        UserRuleAttribute::JobTitle,
    ];

    /// The attribute's name in a membership rule.
    pub fn property(self) -> &'static str {
        match self {
            UserRuleAttribute::Department => "department",
            UserRuleAttribute::CompanyName => "companyName",
            UserRuleAttribute::OfficeLocation => "physicalDeliveryOfficeName",
            UserRuleAttribute::Country => "country",
            UserRuleAttribute::JobTitle => "jobTitle",
        }
    }

    /// Operator-facing label.
    pub fn label(self) -> &'static str {
        match self {
            UserRuleAttribute::Department => "Department",
            UserRuleAttribute::CompanyName => "Company name",
            UserRuleAttribute::OfficeLocation => "Office location",
            UserRuleAttribute::Country => "Country",
            UserRuleAttribute::JobTitle => "Job title",
        }
    }
}

/// Why a builder value can't become a membership rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserRuleError {
    /// Microsoft documents no escape for a backtick in a rule value.
    Backtick,
}

impl std::fmt::Display for UserRuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UserRuleError::Backtick => write!(
                f,
                "A value with a backtick can't be written safely by the builder; write this rule in the advanced field."
            ),
        }
    }
}

/// The membership rule "users whose `attribute` equals `value`" (trimmed).
/// Microsoft escapes a double quotation mark with a backtick (a backslash is
/// no escape, so it stays as typed); a backtick itself is refused, since how
/// to escape one is undocumented.
pub fn user_rule(attribute: UserRuleAttribute, value: &str) -> Result<String, UserRuleError> {
    let value = value.trim();
    if value.contains('`') {
        return Err(UserRuleError::Backtick);
    }
    let quoted = value.replace('"', "`\"");
    Ok(format!("(user.{} -eq \"{quoted}\")", attribute.property()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoping::{MICROSOFT_GRAPH_APP_ID, OFFICE365_EXCHANGE_ONLINE_APP_ID};

    const GRAPH: Option<&str> = Some(MICROSOFT_GRAPH_APP_ID);

    #[test]
    fn mapping_carries_the_resource() {
        let m = directory_write_mapping(GRAPH, "User.ReadWrite.All").expect("mapped");
        assert_eq!(m.role_name, "User Administrator");
        assert_eq!(m.role_template_id, "fe930be7-5e62-47db-91af-98c3a49a38b1");
        assert_eq!(m.read_permission, "User.Read.All");
        assert_eq!(m.member_kind, AdminUnitMemberKind::User);
        assert!(
            directory_write_mapping(Some(OFFICE365_EXCHANGE_ONLINE_APP_ID), "User.ReadWrite.All")
                .is_none()
        );
        assert!(directory_write_mapping(None, "User.ReadWrite.All").is_none());
        assert!(directory_write_mapping(GRAPH, "Directory.ReadWrite.All").is_none());
        assert_eq!(
            directory_write_mapping(GRAPH, "Group.ReadWrite.All").map(|m| m.member_kind),
            Some(AdminUnitMemberKind::Group)
        );
        assert_eq!(
            directory_write_mapping(GRAPH, "Device.ReadWrite.All").map(|m| m.role_name),
            Some("Cloud Device Administrator")
        );
        assert!(is_scopable_directory_write_resource_permission(
            GRAPH,
            "Group.ReadWrite.All"
        ));
        assert!(!is_scopable_directory_write_resource_permission(
            None,
            "Group.ReadWrite.All"
        ));
    }

    #[test]
    fn every_mapping_discloses_both_ways() {
        assert_eq!(DIRECTORY_WRITE_MAPPINGS.len(), 3);
        for m in DIRECTORY_WRITE_MAPPINGS {
            assert!(!m.also_allows.is_empty(), "{}", m.permission);
            assert!(!m.no_longer.is_empty(), "{}", m.permission);
            assert!(crate::guid::is_guid(m.role_template_id), "{}", m.permission);
        }
    }

    #[test]
    fn tenant_read_accepts_broader_reads() {
        let m = directory_write_mapping(GRAPH, "User.ReadWrite.All").unwrap();
        for ok in [
            "User.Read.All",
            "Directory.Read.All",
            "Directory.ReadWrite.All",
        ] {
            assert!(satisfies_tenant_read(m, GRAPH, ok), "{ok}");
        }
        assert!(!satisfies_tenant_read(m, GRAPH, "Group.Read.All"));
        assert!(!satisfies_tenant_read(
            m,
            Some(OFFICE365_EXCHANGE_ONLINE_APP_ID),
            "User.Read.All"
        ));
        assert!(!satisfies_tenant_read(m, None, "User.Read.All"));
    }

    #[test]
    fn covering_roles() {
        let m = directory_write_mapping(GRAPH, "User.ReadWrite.All").unwrap();
        assert!(covers_tenant_wide(
            m,
            "fe930be7-5e62-47db-91af-98c3a49a38b1"
        ));
        assert!(covers_tenant_wide(m, GLOBAL_ADMIN_ROLE_TEMPLATE_ID));
        assert!(covers_tenant_wide(
            m,
            &GLOBAL_ADMIN_ROLE_TEMPLATE_ID.to_uppercase()
        ));
        // Helpdesk Administrator does not cover User Administrator.
        assert!(!covers_tenant_wide(
            m,
            "729827e3-9c14-49f7-bb1b-9608f156bbb8"
        ));
    }

    #[test]
    fn user_rule_quotes() {
        assert_eq!(
            user_rule(UserRuleAttribute::Department, "Finance"),
            Ok(r#"(user.department -eq "Finance")"#.to_string())
        );
        // Microsoft: escape a double quotation mark with a backtick (C1a).
        assert_eq!(
            user_rule(UserRuleAttribute::CompanyName, r#"Contoso "EU""#),
            Ok(r#"(user.companyName -eq "Contoso `"EU`"")"#.to_string())
        );
        // A backslash is not an escape in a rule: it stays as typed.
        assert_eq!(
            user_rule(UserRuleAttribute::CompanyName, r"Contoso\EU"),
            Ok(r#"(user.companyName -eq "Contoso\EU")"#.to_string())
        );
        assert_eq!(
            user_rule(UserRuleAttribute::JobTitle, " Contractor "),
            Ok(r#"(user.jobTitle -eq "Contractor")"#.to_string()),
            "the value is trimmed"
        );
        // How to escape a backtick is undocumented: refused, not guessed.
        assert!(user_rule(UserRuleAttribute::Department, "R`D").is_err());
    }

    /// Every attribute the builder offers is a string property Microsoft
    /// documents for dynamic membership rules (C1b). Source: "Properties of
    /// type string", https://learn.microsoft.com/en-us/entra/identity/users/groups-dynamic-membership#supported-properties
    /// (admin units use the same attributes).
    #[test]
    fn every_builder_attribute_is_a_documented_rule_property() {
        const DOCUMENTED: &[&str] = &[
            "city",
            "companyName",
            "country",
            "department",
            "displayName",
            "employeeId",
            "facsimileTelephoneNumber",
            "givenName",
            "jobTitle",
            "mail",
            "mailNickName",
            "mobile",
            "objectId",
            "onPremisesDistinguishedName",
            "onPremisesSecurityIdentifier",
            "passwordPolicies",
            "physicalDeliveryOfficeName",
            "postalCode",
            "preferredLanguage",
            "sipProxyAddress",
            "state",
            "streetAddress",
            "surname",
            "telephoneNumber",
            "usageLocation",
            "userPrincipalName",
            "userType",
        ];
        for a in UserRuleAttribute::ALL {
            assert!(DOCUMENTED.contains(&a.property()), "{}", a.property());
        }
    }

    #[test]
    fn disclosures_match_microsofts_unit_scope_tables() {
        let groups = directory_write_mapping(GRAPH, "Group.ReadWrite.All").unwrap();
        assert!(
            groups.also_allows.iter().all(|l| !l.contains("naming")),
            "a unit-scoped Groups Administrator can't manage naming or expiration policies"
        );
        assert!(
            groups.no_longer.iter().any(|l| l.contains("conversations")),
            "Group.ReadWrite.All covers conversations; the role doesn't"
        );
        let users = directory_write_mapping(GRAPH, "User.ReadWrite.All").unwrap();
        assert!(users.no_longer.iter().any(|l| l.contains("photo")));
    }

    #[test]
    fn the_graph_resource_matches_in_any_case() {
        let upper = MICROSOFT_GRAPH_APP_ID.to_uppercase();
        let m = directory_write_mapping(Some(&upper), "User.ReadWrite.All").expect("mapped");
        assert!(satisfies_tenant_read(m, Some(&upper), "User.Read.All"));
        assert!(covering_permission(Some(&upper), "Directory.ReadWrite.All"));
    }

    #[test]
    fn broader_tenant_roles_and_directory_write_cover_the_limit() {
        let groups = directory_write_mapping(GRAPH, "Group.ReadWrite.All").unwrap();
        assert_eq!(
            covering_role_name(groups, "fe930be7-5e62-47db-91af-98c3a49a38b1"),
            Some("User Administrator"),
            "a tenant-wide User Administrator writes every group"
        );
        for m in DIRECTORY_WRITE_MAPPINGS {
            assert_eq!(
                covering_role_name(m, PRIVILEGED_ROLE_ADMIN_ROLE_TEMPLATE_ID),
                Some("Privileged Role Administrator"),
                "{}",
                m.permission
            );
            assert_eq!(
                covering_role_name(m, GLOBAL_ADMIN_ROLE_TEMPLATE_ID),
                Some("Global Administrator")
            );
            assert_eq!(covering_role_name(m, m.role_template_id), Some(m.role_name));
        }
        let users = directory_write_mapping(GRAPH, "User.ReadWrite.All").unwrap();
        assert_eq!(
            covering_role_name(users, "fdd7a751-b60b-444a-984c-02652fe8fa1c"),
            None
        );
        for covers in [
            "Directory.ReadWrite.All",
            "RoleManagement.ReadWrite.Directory",
            "AppRoleAssignment.ReadWrite.All",
        ] {
            assert!(covering_permission(GRAPH, covers), "{covers}");
            for elsewhere in [Some(OFFICE365_EXCHANGE_ONLINE_APP_ID), None] {
                assert!(!covering_permission(elsewhere, covers), "{covers}");
            }
        }
        for doesnt in [
            "Directory.Read.All",
            "RoleManagement.Read.Directory",
            "GroupMember.ReadWrite.All",
            "User.ReadWrite.All",
        ] {
            assert!(!covering_permission(GRAPH, doesnt), "{doesnt}");
        }
    }

    /// Every holding that voids the limit is named, once, and nothing else is.
    #[test]
    fn covering_names_lists_every_role_and_permission_once() {
        let users = directory_write_mapping(GRAPH, "User.ReadWrite.All").unwrap();
        assert_eq!(
            covering_names(
                users,
                [
                    GLOBAL_ADMIN_ROLE_TEMPLATE_ID,
                    "729827e3-9c14-49f7-bb1b-9608f156bbb8",
                    GLOBAL_ADMIN_ROLE_TEMPLATE_ID,
                ],
                [
                    "User.Read.All",
                    "RoleManagement.ReadWrite.Directory",
                    "Directory.ReadWrite.All",
                    "RoleManagement.ReadWrite.Directory",
                ],
            ),
            [
                "Global Administrator",
                "RoleManagement.ReadWrite.Directory",
                "Directory.ReadWrite.All"
            ]
        );
        assert!(covering_names(users, [], ["User.ReadWrite.All"]).is_empty());
    }

    /// The copy says which of the two it is: writes that already reach
    /// everyone, or an app that can lift its own limit. Beside a grant that
    /// writes everyone, the first is what is true.
    #[test]
    fn the_covering_copy_tells_a_live_reach_from_one_the_app_can_give_itself() {
        const REACHES: &str = "its writes still reach everyone";
        const CAN_LIFT: &str = "it can give itself tenant-wide write access again";
        for (covering, says) in [
            (&["Directory.ReadWrite.All"][..], REACHES),
            (&["Global Administrator"], REACHES),
            (&["User Administrator"], REACHES),
            (&["Privileged Role Administrator"], CAN_LIFT),
            (&["RoleManagement.ReadWrite.Directory"], CAN_LIFT),
            (&["AppRoleAssignment.ReadWrite.All"], CAN_LIFT),
            (
                &[
                    "RoleManagement.ReadWrite.Directory",
                    "AppRoleAssignment.ReadWrite.All",
                ],
                CAN_LIFT,
            ),
            (
                &["AppRoleAssignment.ReadWrite.All", "Directory.ReadWrite.All"],
                REACHES,
            ),
        ] {
            let note = covering_note(covering).expect("something covers");
            assert_eq!(
                note,
                format!("also holds {} tenant-wide, so {says}", covering.join(", "))
            );
            let warning = covering_warning(covering).expect("something covers");
            let them = if covering.len() == 1 { "it" } else { "them" };
            assert_eq!(
                warning,
                format!("The app {note}. Remove {them} to make the limit real.")
            );
        }
        assert_eq!(covering_note::<&str>(&[]), None);
        assert_eq!(covering_warning::<&str>(&[]), None);
    }
}
