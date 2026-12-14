use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum DirectBypass {
    Fragment {
        #[serde(default)]
        fragment: Fragment,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fragment {
    packets: String,
    length: String,
    interval: String,
}

impl Default for Fragment {
    fn default() -> Self {
        Self {
            packets: "tlshello".into(),
            length: "100-200".into(),
            interval: "10-20".into(),
        }
    }
}

fn range(value: &str, min: u16, max: u16) -> bool {
    let (a, b) = value.split_once('-').unwrap_or((value, value));
    let number = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|v| (min..=max).contains(v) && s.bytes().all(|x| x.is_ascii_digit()))
    };
    matches!((number(a), number(b)), (Some(a), Some(b)) if a <= b)
}

impl DirectBypass {
    pub(super) fn validate(&self) -> Result<()> {
        let valid = match self {
            Self::Fragment { fragment } => {
                fragment.packets == "tlshello"
                    && range(&fragment.length, 1, 16384)
                    && range(&fragment.interval, 0, 1000)
            }
        };
        ensure!(valid, message!(invalid_direct_bypass));
        Ok(())
    }

    pub(super) fn configure(&self, limits: &[Value], outbounds: &mut Vec<Value>) {
        let mut exit = json!({"tag":"direct-dpi","protocol":"freedom",
            "settings":{"domainStrategy":"ForceIP","finalRules":limits}});
        match self {
            Self::Fragment { fragment } => exit["settings"]["fragment"] = json!(fragment),
        }
        outbounds.push(exit);
    }
}
