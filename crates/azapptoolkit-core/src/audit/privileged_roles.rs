//! The Microsoft Entra built-in roles Microsoft labels **privileged**, tiered
//! for audit Rule 27 (an application that holds one across the whole tenant)
//! and Rule 29 (one that holds it over administrative units only).
//!
//! Source: the "Privileged" label, template ids and per-role actions on
//! <https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference>
//! (page dated 2026-11-03; 35 roles). A role that is not in the table, a custom
//! role included, is not scored: its reach can't be judged from its id.
//! Directory Synchronization Accounts is left out for the same reason, since
//! the page does not label it privileged.

use super::HeldDirectoryRole;
use super::permissions::{
    PTS_HIGH_RISK_APP_PERM, PTS_MEDIUM_RISK_APP_PERM, PTS_SCOPED_HIGH_RISK_DIRECTORY,
    PTS_SCOPED_MEDIUM_RISK_MAIL, PTS_TIER0_APP_PERM,
};

/// How much a privileged role can do when held tenant-wide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedRoleTier {
    /// Self-sufficient, the bar of [`super::TIER0_APP_PERMISSIONS`]: the role
    /// alone is a path to Global Administrator or to taking over the tenant.
    TierZero,
    /// Changes privileged objects, but needs another step or reaches only part
    /// of the tenant.
    Write,
    /// Reads privileged data and changes nothing.
    ReadOnly,
}

impl PrivilegedRoleTier {
    /// Points per role held: the weight of an application permission of the
    /// same reach, so a role and the permission it matches rank alike.
    pub(super) fn points(self) -> u32 {
        match self {
            PrivilegedRoleTier::TierZero => PTS_TIER0_APP_PERM,
            PrivilegedRoleTier::Write => PTS_HIGH_RISK_APP_PERM,
            PrivilegedRoleTier::ReadOnly => PTS_MEDIUM_RISK_APP_PERM,
        }
    }

    /// Points for a role held over administrative units only, once however
    /// many units. A write role weighs what Rule 26 gives a limited directory
    /// write. A tier 0 role keeps a full high-risk weight: today that is only
    /// Privileged Authentication Administrator, which resets any member's
    /// sign-in methods, an administrator's included, so the limit alone doesn't
    /// close its path to Global Administrator. Microsoft lets no read-only role
    /// be limited this way; one would weigh what a limited read does.
    pub(super) fn unit_limited_points(self) -> u32 {
        match self {
            PrivilegedRoleTier::TierZero => PTS_HIGH_RISK_APP_PERM,
            PrivilegedRoleTier::Write => PTS_SCOPED_HIGH_RISK_DIRECTORY,
            PrivilegedRoleTier::ReadOnly => PTS_SCOPED_MEDIUM_RISK_MAIL,
        }
    }
}

/// One row of [`PRIVILEGED_DIRECTORY_ROLES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivilegedDirectoryRole {
    /// The same in every tenant.
    pub template_id: &'static str,
    pub name: &'static str,
    pub tier: PrivilegedRoleTier,
    /// Microsoft lets it be assigned over one administrative unit instead of
    /// the whole tenant ("Roles that can be assigned with administrative unit
    /// scope",
    /// <https://learn.microsoft.com/entra/identity/role-based-access-control/manage-roles-portal>).
    pub fits_admin_unit: bool,
}

impl PrivilegedDirectoryRole {
    const fn fits_admin_unit(mut self) -> Self {
        self.fits_admin_unit = true;
        self
    }
}

const fn role(
    template_id: &'static str,
    name: &'static str,
    tier: PrivilegedRoleTier,
) -> PrivilegedDirectoryRole {
    PrivilegedDirectoryRole {
        template_id,
        name,
        tier,
        fits_admin_unit: false,
    }
}

use PrivilegedRoleTier::{ReadOnly, TierZero, Write};

/// Every role the page labels privileged. A role is tier 0 when Microsoft
/// documents that it can do what a tier-0 permission grants; the comment names
/// it.
///
/// Kept at [`PrivilegedRoleTier::Write`] on purpose:
/// - Authentication, Helpdesk, Password and User Administrator reset sign-in
///   methods of non-administrators and a few minor roles, never a privileged
///   administrator's.
/// - Application Developer reaches only the applications it owns.
/// - Directory Writers, Identity Governance and User Administrator can update
///   app role assignments, but consenting to application permissions is a
///   separate action (`managePermissionGrantsForAll`) they don't have.
/// - Tenant Governance Administrator manages app role assignments only through
///   Microsoft's own governance application.
pub const PRIVILEGED_DIRECTORY_ROLES: &[PrivilegedDirectoryRole] = &[
    // Holds every directory action.
    role(
        "62e90394-69f5-4237-9190-012177145e10",
        "Global Administrator",
        TierZero,
    ),
    // Assigns any role: `RoleManagement.ReadWrite.Directory`.
    role(
        "e8611ab8-c189-46e8-94e1-60213ab1f814",
        "Privileged Role Administrator",
        TierZero,
    ),
    // Resets any administrator's sign-in methods:
    // `UserAuthenticationMethod.ReadWrite.All`.
    role(
        "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",
        "Privileged Authentication Administrator",
        TierZero,
    )
    .fits_admin_unit(),
    // Both add a credential to any application: `Application.ReadWrite.All`.
    role(
        "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",
        "Application Administrator",
        TierZero,
    ),
    role(
        "158c047a-c907-4556-b7ef-446551a6b5f7",
        "Cloud Application Administrator",
        TierZero,
    ),
    // Adds and federates domains, then signs in as anyone:
    // `Domain.ReadWrite.All`.
    role(
        "8329153b-31d0-4727-b945-745eb3bc5f31",
        "Domain Name Administrator",
        TierZero,
    ),
    // Both create a domain's federation configuration, the same path. The role
    // page gives External Identity Provider Administrator only the federation
    // update, but "Create internalDomainFederation"
    // (`/graph/api/domain-post-federationconfiguration`) lists it beside Domain
    // Name, Hybrid Identity and Security Administrator.
    role(
        "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",
        "Hybrid Identity Administrator",
        TierZero,
    ),
    role(
        "be2f45a1-457d-42af-a067-6ec1fa63bc45",
        "External Identity Provider Administrator",
        TierZero,
    ),
    // Creates and deletes Conditional Access policies:
    // `Policy.ReadWrite.ConditionalAccess`. Security Administrator also creates
    // federation configurations.
    role(
        "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",
        "Conditional Access Administrator",
        TierZero,
    ),
    role(
        "194ae4cb-b126-40b2-bd5b-6091b380977d",
        "Security Administrator",
        TierZero,
    ),
    // Deprecated partner roles, still assignable. Tier1 updates any
    // application's credentials; Tier2 also assigns roles.
    role(
        "4ba39ca4-527c-499a-b93d-d9b492c50246",
        "Partner Tier1 Support",
        TierZero,
    ),
    role(
        "e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8",
        "Partner Tier2 Support",
        TierZero,
    ),
    role(
        "db506228-d27e-4b7d-95e5-295956d6615f",
        "Agent ID Administrator",
        Write,
    ),
    role(
        "d2562ede-74db-457e-a7b6-544e236ebb61",
        "AI Administrator",
        Write,
    ),
    role(
        "cf1c38e5-3621-4004-a7cb-879624dced7c",
        "Application Developer",
        Write,
    ),
    role(
        "ecb2c6bf-0ab6-418e-bd87-7986f8d63bbe",
        "Attribute Provisioning Administrator",
        Write,
    ),
    role(
        "c4e39bd9-1100-46d3-8c65-fb160da0071f",
        "Authentication Administrator",
        Write,
    )
    .fits_admin_unit(),
    role(
        "25a516ed-2fa0-40ea-a2d0-12923a21473a",
        "Authentication Extensibility Administrator",
        Write,
    ),
    role(
        "0b00bede-4072-4d22-b441-e7df02a1ef63",
        "Authentication Extensibility Password Administrator",
        Write,
    ),
    role(
        "aaf43236-0c0d-4d5f-883a-6955382ac081",
        "B2C IEF Keyset Administrator",
        Write,
    ),
    role(
        "7698a772-787b-4ac8-901f-60d6b08affd2",
        "Cloud Device Administrator",
        Write,
    )
    .fits_admin_unit(),
    role(
        "9360feb5-f418-4baa-8175-e2a00bac4301",
        "Directory Writers",
        Write,
    ),
    role(
        "58f930cc-fcf4-4152-852c-1d7dbf502139",
        "Entra SOC Identity Responder",
        Write,
    ),
    role(
        "729827e3-9c14-49f7-bb1b-9608f156bbb8",
        "Helpdesk Administrator",
        Write,
    )
    .fits_admin_unit(),
    role(
        "45d8d3c5-c802-45c6-b32a-1d70b5e1e86e",
        "Identity Governance Administrator",
        Write,
    ),
    role(
        "3a2c62db-5318-420d-8d74-23affee5d9d5",
        "Intune Administrator",
        Write,
    ),
    role(
        "59d46f88-662b-457b-bceb-5c3809e5908f",
        "Lifecycle Workflows Administrator",
        Write,
    ),
    role(
        "966707d0-3269-4727-9be2-8c3a10f19b9d",
        "Password Administrator",
        Write,
    )
    .fits_admin_unit(),
    role(
        "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f",
        "Security Operator",
        Write,
    ),
    role(
        "1981f584-96e9-4a6f-95b0-f522373f8fae",
        "Tenant Governance Administrator",
        Write,
    ),
    role(
        "fe930be7-5e62-47db-91af-98c3a49a38b1",
        "User Administrator",
        Write,
    )
    .fits_admin_unit(),
    role(
        "1fe13547-53f6-408d-ac04-7f8eed167b38",
        "AI Reader",
        ReadOnly,
    ),
    role(
        "422218e4-db15-4ef9-bbe0-8afb41546d79",
        "Attribute Provisioning Reader",
        ReadOnly,
    ),
    role(
        "f2ef992c-3afb-46b9-b7cf-a126ee74c451",
        "Global Reader",
        ReadOnly,
    ),
    role(
        "5d6b6bb7-de71-4623-b4af-96380a352509",
        "Security Reader",
        ReadOnly,
    ),
];

/// The privileged roles among `held` that apply to the whole tenant, each once,
/// in table order (tier 0 first). A role held over administrative units only is
/// [`unit_limited_privileged_roles`]'s.
pub fn tenant_wide_privileged_roles(
    held: &[HeldDirectoryRole],
) -> Vec<&'static PrivilegedDirectoryRole> {
    PRIVILEGED_DIRECTORY_ROLES
        .iter()
        .filter(|role| {
            held.iter().any(|h| {
                h.admin_unit.is_none() && h.role_template_id.eq_ignore_ascii_case(role.template_id)
            })
        })
        .collect()
}

/// The privileged roles among `held` that apply to one or more administrative
/// units and not to the whole tenant, each once with its units' names, in table
/// order (tier 0 first). With [`tenant_wide_privileged_roles`] it covers every
/// privileged role held.
pub fn unit_limited_privileged_roles(
    held: &[HeldDirectoryRole],
) -> Vec<(&'static PrivilegedDirectoryRole, Vec<&str>)> {
    let tenant_wide = tenant_wide_privileged_roles(held);
    PRIVILEGED_DIRECTORY_ROLES
        .iter()
        .filter(|role| !tenant_wide.contains(role))
        .filter_map(|role| {
            let units: Vec<&str> = held
                .iter()
                .filter(|h| h.role_template_id.eq_ignore_ascii_case(role.template_id))
                .filter_map(|h| h.admin_unit.as_ref().map(|(_, name)| name.as_str()))
                .collect();
            (!units.is_empty()).then_some((role, units))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// The page labels 35 roles privileged. A typo in an id would silently
    /// drop that role from the audit.
    #[test]
    fn the_table_holds_each_privileged_role_once() {
        assert_eq!(PRIVILEGED_DIRECTORY_ROLES.len(), 35);
        let ids: HashSet<&str> = PRIVILEGED_DIRECTORY_ROLES
            .iter()
            .map(|r| r.template_id)
            .collect();
        let names: HashSet<&str> = PRIVILEGED_DIRECTORY_ROLES.iter().map(|r| r.name).collect();
        assert_eq!((ids.len(), names.len()), (35, 35));
        for r in PRIVILEGED_DIRECTORY_ROLES {
            let parts: Vec<usize> = r.template_id.split('-').map(str::len).collect();
            assert_eq!(parts, [8, 4, 4, 4, 12], "{}", r.name);
            assert!(
                r.template_id
                    .chars()
                    .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "{}",
                r.name
            );
        }
    }

    /// The capabilities catalog and the admin-unit table name some of the same
    /// roles; one id can't mean two roles.
    #[test]
    fn ids_agree_with_the_other_role_tables() {
        let named = |id: &str| {
            PRIVILEGED_DIRECTORY_ROLES
                .iter()
                .find(|r| r.template_id == id)
                .map(|r| r.name)
        };
        let mut shared = 0;
        for cap in crate::capabilities::CAPABILITIES {
            for (name, id) in cap.directory_roles_any {
                if let Some(ours) = id.and_then(named) {
                    assert_eq!(ours, *name);
                    shared += 1;
                }
            }
        }
        for m in crate::scoping::admin_unit::DIRECTORY_WRITE_MAPPINGS {
            if let Some(ours) = named(m.role_template_id) {
                assert_eq!(ours, m.role_name);
                shared += 1;
            }
        }
        assert!(shared > 0, "no shared role: the comparison is broken");
    }

    #[test]
    fn read_only_roles_are_the_readers() {
        for r in PRIVILEGED_DIRECTORY_ROLES {
            assert_eq!(
                r.tier == PrivilegedRoleTier::ReadOnly,
                r.name.ends_with("Reader"),
                "{}",
                r.name
            );
        }
    }
}
