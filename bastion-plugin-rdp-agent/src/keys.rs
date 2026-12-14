//! `key` actions: the vault's allow-list (`bv_mcp::dispatcher::
//! check_rdp_keys`) as PS/2 set-1 scancodes. Navigation-cluster keys and the
//! Windows key are `E0`-prefixed on a real keyboard, so they carry the RDP
//! extended flag; without it Windows reads them as the numeric keypad.

// Letters and digits are sent by position (US layout), as RDP clients send
// shortcuts. Text never goes through here: `type` uses Unicode events.

/// A modifier, in the vault's canonical order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Modifier {
    Ctrl,
    Alt,
    Shift,
    Win,
}

impl Modifier {
    pub const ALL: [Modifier; 4] = [Modifier::Ctrl, Modifier::Alt, Modifier::Shift, Modifier::Win];

    pub fn name(self) -> &'static str {
        match self {
            Self::Ctrl => "ctrl",
            Self::Alt => "alt",
            Self::Shift => "shift",
            Self::Win => "win",
        }
    }

    /// The left-hand key of each.
    pub fn scancode(self) -> Scancode {
        match self {
            Self::Ctrl => Scancode::plain(0x1D),
            Self::Alt => Scancode::plain(0x38),
            Self::Shift => Scancode::plain(0x2A),
            Self::Win => Scancode::extended(0x5B),
        }
    }
}

/// A set-1 make code and whether it is `E0`-prefixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scancode {
    pub code: u8,
    pub extended: bool,
}

impl Scancode {
    const fn plain(code: u8) -> Self {
        Self { code, extended: false }
    }

    const fn extended(code: u8) -> Self {
        Self { code, extended: true }
    }
}

/// The 15 named keys (`RDP_NAMED_KEYS`).
const NAMED: [(&str, Scancode); 15] = [
    ("enter", Scancode::plain(0x1C)),
    ("tab", Scancode::plain(0x0F)),
    ("escape", Scancode::plain(0x01)),
    ("backspace", Scancode::plain(0x0E)),
    ("delete", Scancode::extended(0x53)),
    ("insert", Scancode::extended(0x52)),
    ("home", Scancode::extended(0x47)),
    ("end", Scancode::extended(0x4F)),
    ("pageup", Scancode::extended(0x49)),
    ("pagedown", Scancode::extended(0x51)),
    ("up", Scancode::extended(0x48)),
    ("down", Scancode::extended(0x50)),
    ("left", Scancode::extended(0x4B)),
    ("right", Scancode::extended(0x4D)),
    ("space", Scancode::plain(0x39)),
];

/// Letter rows of a US keyboard, each with its first scancode.
const LETTER_ROWS: [(&str, u8); 3] = [("qwertyuiop", 0x10), ("asdfghjkl", 0x1E), ("zxcvbnm", 0x2C)];

/// The scancode of an allow-listed key name; `None` for anything else.
pub fn key_scancode(name: &str) -> Option<Scancode> {
    if let Some((_, sc)) = NAMED.iter().find(|(n, _)| *n == name) {
        return Some(*sc);
    }
    let mut chars = name.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        for (row, base) in LETTER_ROWS {
            if let Some(i) = row.find(c) {
                return Some(Scancode::plain(base + i as u8));
            }
        }
        return match c {
            '1'..='9' => Some(Scancode::plain(0x02 + (c as u8 - b'1'))),
            '0' => Some(Scancode::plain(0x0B)),
            _ => None,
        };
    }
    let n: u8 = name.strip_prefix('f').filter(|d| !d.starts_with('0'))?.parse().ok()?;
    match n {
        1..=10 => Some(Scancode::plain(0x3B + (n - 1))),
        11 => Some(Scancode::plain(0x57)),
        12 => Some(Scancode::plain(0x58)),
        _ => None,
    }
}

/// A validated `key` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChord {
    /// Pressed in this (canonical) order, released in reverse.
    pub modifiers: Vec<Modifier>,
    pub key_name: String,
    pub key: Scancode,
}

/// `[ctrl+][alt+][shift+][win+]<key>`, canonical as the vault routes it:
/// lower case, each modifier once and in order, an allow-listed key, and
/// never the Secure Attention Sequence.
pub fn parse_chord(keys: &str) -> Result<KeyChord, String> {
    if keys.is_empty() || keys.len() > 64 {
        return Err("`keys` must be 1-64 bytes".into());
    }
    let parts: Vec<&str> = keys.split('+').collect();
    let (key_name, held) = parts.split_last().ok_or("`keys` is empty")?;
    let mut modifiers: Vec<Modifier> = Vec::new();
    for m in held {
        let modifier = Modifier::ALL
            .into_iter()
            .find(|x| x.name() == *m)
            .ok_or_else(|| format!("`keys` holds `{}`, which is not a modifier", printable(m)))?;
        if modifiers.last().is_some_and(|prev| *prev >= modifier) {
            return Err("`keys` modifiers must appear once each, in the order ctrl+alt+shift+win".into());
        }
        modifiers.push(modifier);
    }
    let key = key_scancode(key_name)
        .ok_or_else(|| format!("`keys` ends in `{}`, which is not an allowed key", printable(key_name)))?;
    let sas = modifiers.contains(&Modifier::Ctrl)
        && modifiers.contains(&Modifier::Alt)
        && (*key_name == "delete" || *key_name == "end");
    if sas {
        return Err("the Secure Attention Sequence cannot be sent".into());
    }
    Ok(KeyChord { modifiers, key_name: key_name.to_string(), key })
}

fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(32).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vault's whole allow-list maps, and nothing else does.
    #[test]
    fn every_allowed_key_has_a_scancode() {
        let mut allowed: Vec<String> = ('a'..='z').chain('0'..='9').map(String::from).collect();
        allowed.extend((1..=12).map(|n| format!("f{n}")));
        allowed.extend(NAMED.iter().map(|(n, _)| n.to_string()));
        for name in &allowed {
            assert!(key_scancode(name).is_some(), "{name}");
        }
        for name in ["f0", "f01", "f13", "A", "Enter", "esc", "capslock", "numlock", "printscreen", "", "aa", "-"] {
            assert_eq!(key_scancode(name), None, "{name}");
        }
        let codes: std::collections::BTreeSet<(u8, bool)> =
            allowed.iter().map(|n| key_scancode(n).map(|s| (s.code, s.extended)).unwrap()).collect();
        assert_eq!(codes.len(), allowed.len(), "no two names share a scancode");
    }

    #[test]
    fn scancodes_are_set_one_positions() {
        let sc = |n: &str| key_scancode(n).unwrap();
        assert_eq!(sc("q"), Scancode::plain(0x10));
        assert_eq!(sc("p"), Scancode::plain(0x19));
        assert_eq!(sc("a"), Scancode::plain(0x1E));
        assert_eq!(sc("l"), Scancode::plain(0x26));
        assert_eq!(sc("z"), Scancode::plain(0x2C));
        assert_eq!(sc("m"), Scancode::plain(0x32));
        assert_eq!(sc("1"), Scancode::plain(0x02));
        assert_eq!(sc("9"), Scancode::plain(0x0A));
        assert_eq!(sc("0"), Scancode::plain(0x0B));
        assert_eq!(sc("f1"), Scancode::plain(0x3B));
        assert_eq!(sc("f10"), Scancode::plain(0x44));
        assert_eq!(sc("f11"), Scancode::plain(0x57));
        assert_eq!(sc("f12"), Scancode::plain(0x58));
        assert_eq!(sc("enter"), Scancode::plain(0x1C));
        assert_eq!(sc("space"), Scancode::plain(0x39));
    }

    /// §7.2: arrows, Home, End, Insert, Delete (and Page Up/Down, also on
    /// the navigation cluster) carry the extended flag; nothing else does.
    #[test]
    fn the_navigation_cluster_is_extended() {
        for name in ["up", "down", "left", "right", "home", "end", "insert", "delete", "pageup", "pagedown"] {
            assert!(key_scancode(name).unwrap().extended, "{name}");
        }
        for name in ["enter", "tab", "escape", "backspace", "space", "a", "0", "f5"] {
            assert!(!key_scancode(name).unwrap().extended, "{name}");
        }
        assert!(Modifier::Win.scancode().extended);
        assert!(!Modifier::Ctrl.scancode().extended && !Modifier::Alt.scancode().extended);
    }

    #[test]
    fn a_chord_is_canonical_or_refused() {
        let c = parse_chord("ctrl+shift+t").unwrap();
        assert_eq!(c.modifiers, vec![Modifier::Ctrl, Modifier::Shift]);
        assert_eq!(c.key, Scancode::plain(0x14));
        assert_eq!(parse_chord("win+r").unwrap().modifiers, vec![Modifier::Win]);
        assert_eq!(parse_chord("alt+delete").unwrap().key, Scancode::extended(0x53));
        for bad in [
            "ctrl+alt+delete",
            "ctrl+alt+end",
            "ctrl+alt+shift+delete",
            "shift+ctrl+t",
            "ctrl+ctrl+t",
            "ctrl",
            "ctrl+",
            "+t",
            "meta+t",
            "CTRL+t",
            "",
        ] {
            assert!(parse_chord(bad).is_err(), "{bad}");
        }
        assert!(parse_chord(&"a".repeat(65)).is_err());
    }
}
