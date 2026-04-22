//! Module registry + launch policy.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

use crate::error::{Error, Result};
use crate::rbac::{ent, Role};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Module {
    pub id: String,
    pub display_name: String,
    pub entry: String,
    pub preview_entry: Option<String>,
    pub required_entitlement: String,
    pub roles: Vec<Role>,
    #[serde(default)] pub user_preview: bool,
    #[serde(default)] pub restricted: bool,
}

#[derive(Default)]
pub struct Registry { by_id: HashMap<String, Module> }

impl Registry {
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let mut reg = Registry::default();
        if !dir.exists() { return Ok(reg); }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() { continue; }
            let manifest = path.join("module.json");
            if !manifest.exists() { continue; }
            let txt = std::fs::read_to_string(&manifest)?;
            let m: Module = serde_json::from_str(&txt).map_err(|_| Error::Internal("module_manifest_parse"))?;
            reg.by_id.insert(m.id.clone(), m);
        }
        Ok(reg)
    }

    pub fn built_in_demo() -> Self {
        let mut reg = Registry::default();
        reg.by_id.insert("catalogue".into(), Module {
            id: "catalogue".into(),
            display_name: "Service Catalogue".into(),
            entry: "modules/catalogue/index.html".into(),
            preview_entry: Some("modules/catalogue/index.html".into()),
            required_entitlement: ent::CATALOGUE_VIEW.into(),
            roles: vec![Role::User, Role::SuperUser, Role::RootAdmin],
            user_preview: true, restricted: false,
        });
        reg.by_id.insert("demo-a".into(), Module {
            id: "demo-a".into(),
            display_name: "Demo A".into(),
            entry: "modules/demo-a/index.html".into(),
            preview_entry: Some("modules/demo-a/preview.html".into()),
            required_entitlement: ent::MODULE_LAUNCH_APPROVED.into(),
            roles: vec![Role::SuperUser, Role::RootAdmin],
            user_preview: true, restricted: false,
        });
        reg.by_id.insert("protected".into(), Module {
            id: "protected".into(),
            display_name: "Protected Module".into(),
            entry: "modules/protected/index.html".into(),
            preview_entry: None,
            required_entitlement: ent::MODULE_LAUNCH_RESTRICTED.into(),
            roles: vec![Role::RootAdmin],
            user_preview: false, restricted: true,
        });
        reg
    }

    pub fn get(&self, id: &str) -> Option<&Module> { self.by_id.get(id) }

    pub fn list_for_role(&self, role: Role) -> Vec<&Module> {
        let mut out: Vec<&Module> = self.by_id.values().filter(|m| m.roles.contains(&role)).collect();
        out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        out
    }

    pub fn resolve_entry(&self, id: &str, role: Role) -> Result<String> {
        let m = self.by_id.get(id).ok_or(Error::ModuleNotFound)?;
        if !m.roles.contains(&role) { return Err(Error::ModuleNotPermitted); }
        if role == Role::User {
            m.preview_entry.clone().ok_or(Error::ModuleNotPermitted)
        } else {
            Ok(m.entry.clone())
        }
    }
}
