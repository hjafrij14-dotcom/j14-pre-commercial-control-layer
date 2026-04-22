//! Deny-by-default RBAC engine. Roles do not inherit. An entitlement must be
//! explicitly granted for `authorize()` to return Ok.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Role {
    RootAdmin,
    SuperUser,
    User,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::RootAdmin => "RootAdmin",
            Role::SuperUser => "SuperUser",
            Role::User => "User",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "RootAdmin" => Role::RootAdmin,
            "SuperUser" => Role::SuperUser,
            "User" => Role::User,
            _ => return None,
        })
    }
}

pub mod ent {
    pub const CATALOGUE_VIEW: &str = "catalogue.view";
    pub const MODULE_LAUNCH_APPROVED: &str = "module.launch.approved";
    pub const MODULE_LAUNCH_RESTRICTED: &str = "module.launch.restricted";
    pub const MODULE_LAUNCH_USER_PREVIEW: &str = "module.launch.user_preview";
    pub const EXPORT_FULL: &str = "export.full";
    pub const EXPORT_WATERMARKED_PREVIEW: &str = "export.watermarked";
    pub const PUBLISH: &str = "publish";
    pub const ADMIN_USERS: &str = "admin.users";
    pub const ADMIN_DESTINATIONS: &str = "admin.destinations";
    pub const ADMIN_ENTITLEMENTS: &str = "admin.entitlements";
    pub const ADMIN_AUDIT_READ: &str = "admin.audit.read";
    pub const ADMIN_CONSOLE: &str = "admin.console";
}

pub struct Engine {
    map: HashMap<Role, HashSet<&'static str>>,
}

impl Default for Engine {
    fn default() -> Self { Self::new(default_map()) }
}

impl Engine {
    pub fn new(map: HashMap<Role, HashSet<&'static str>>) -> Self { Self { map } }

    pub fn authorize(&self, role: Role, entitlement: &str) -> Result<()> {
        match self.map.get(&role) {
            Some(set) if set.contains(entitlement) => Ok(()),
            _ => Err(Error::NotAuthorised),
        }
    }

    pub fn entitlements(&self, role: Role) -> Vec<&'static str> {
        self.map.get(&role).map(|s| s.iter().copied().collect()).unwrap_or_default()
    }
}

/// Canonical default mapping. Any change MUST be reflected in SECURITY.md.
pub fn default_map() -> HashMap<Role, HashSet<&'static str>> {
    let mut m: HashMap<Role, HashSet<&'static str>> = HashMap::new();

    let mut user: HashSet<&'static str> = HashSet::new();
    user.insert(ent::CATALOGUE_VIEW);
    user.insert(ent::MODULE_LAUNCH_USER_PREVIEW);
    user.insert(ent::EXPORT_WATERMARKED_PREVIEW);
    m.insert(Role::User, user);

    let mut su: HashSet<&'static str> = HashSet::new();
    su.insert(ent::CATALOGUE_VIEW);
    su.insert(ent::MODULE_LAUNCH_APPROVED);
    su.insert(ent::MODULE_LAUNCH_USER_PREVIEW);
    su.insert(ent::EXPORT_FULL);
    su.insert(ent::EXPORT_WATERMARKED_PREVIEW);
    su.insert(ent::PUBLISH);
    m.insert(Role::SuperUser, su);

    let mut ra: HashSet<&'static str> = HashSet::new();
    ra.insert(ent::CATALOGUE_VIEW);
    ra.insert(ent::MODULE_LAUNCH_APPROVED);
    ra.insert(ent::MODULE_LAUNCH_RESTRICTED);
    ra.insert(ent::MODULE_LAUNCH_USER_PREVIEW);
    ra.insert(ent::EXPORT_FULL);
    ra.insert(ent::EXPORT_WATERMARKED_PREVIEW);
    ra.insert(ent::PUBLISH);
    ra.insert(ent::ADMIN_USERS);
    ra.insert(ent::ADMIN_DESTINATIONS);
    ra.insert(ent::ADMIN_ENTITLEMENTS);
    ra.insert(ent::ADMIN_AUDIT_READ);
    ra.insert(ent::ADMIN_CONSOLE);
    m.insert(Role::RootAdmin, ra);

    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_cannot_reach_admin_entitlements() {
        let e = Engine::default();
        assert!(e.authorize(Role::User, ent::ADMIN_USERS).is_err());
        assert!(e.authorize(Role::User, ent::PUBLISH).is_err());
        assert!(e.authorize(Role::User, ent::MODULE_LAUNCH_RESTRICTED).is_err());
    }

    #[test]
    fn super_user_can_publish_but_not_admin() {
        let e = Engine::default();
        assert!(e.authorize(Role::SuperUser, ent::PUBLISH).is_ok());
        assert!(e.authorize(Role::SuperUser, ent::ADMIN_USERS).is_err());
    }

    #[test]
    fn root_admin_has_all() {
        let e = Engine::default();
        for x in [ent::CATALOGUE_VIEW, ent::ADMIN_USERS, ent::ADMIN_AUDIT_READ, ent::PUBLISH] {
            assert!(e.authorize(Role::RootAdmin, x).is_ok());
        }
    }

    #[test]
    fn unknown_entitlement_denies_all() {
        let e = Engine::default();
        for r in [Role::RootAdmin, Role::SuperUser, Role::User] {
            assert!(e.authorize(r, "totally.made.up").is_err());
        }
    }
}
