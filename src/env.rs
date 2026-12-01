use std::collections::BTreeMap;

pub struct CleanEnv {
    vars: BTreeMap<String, String>,
}

impl CleanEnv {
    pub fn minimal(scratch_dir: &str) -> Self {
        let mut vars = BTreeMap::new();
        for key in [
            "SYSTEMROOT",
            "COMSPEC",
            "WINDIR",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
        ] {
            if let Ok(val) = std::env::var(key) {
                vars.insert(key.to_string(), val);
            }
        }
        if let Ok(sysroot) = std::env::var("SYSTEMROOT") {
            vars.insert("PATH".to_string(), format!("{sysroot}\\System32;{sysroot}"));
        }
        vars.insert("TEMP".to_string(), scratch_dir.to_string());
        vars.insert("TMP".to_string(), scratch_dir.to_string());
        Self { vars }
    }

    pub fn bind_appcontainer_paths(&mut self, scratch_dir: &str) {
        self.vars.insert("USERPROFILE".to_string(), scratch_dir.to_string());
        self.vars.insert("LOCALAPPDATA".to_string(), scratch_dir.to_string());
        self.vars.insert("APPDATA".to_string(), scratch_dir.to_string());
    }

    pub fn allow_host_var(&mut self, key: &str) {
        if let Ok(val) = std::env::var(key) {
            self.vars.insert(key.to_string(), val);
        }
    }

    /// Encodes as UTF-16 double-null-terminated block required by CREATE_UNICODE_ENVIRONMENT.
    pub fn to_utf16_block(&self) -> Vec<u16> {
        let mut sorted: Vec<(&String, &String)> = self.vars.iter().collect();
        sorted.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));

        let mut block = Vec::new();
        for (k, v) in sorted {
            let entry = format!("{k}={v}");
            block.extend(entry.encode_utf16());
            block.push(0);
        }
        block.push(0);
        block
    }
}