//! Actions as RDP fast-path input events (MS-RDPBCGR 2.2.8.1.2.2). Each
//! action becomes one or more batches; the session sends a batch, then lets
//! the target catch up before the next (src/session.rs).

use ironrdp::pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags, SynchronizeFlags};
use ironrdp::pdu::input::mouse::{MousePdu, PointerFlags};

use crate::keys::{KeyChord, Scancode};
use crate::request::{Action, Button};

/// One wheel notch (`WHEEL_DELTA`). Positive scrolls up (away from the
/// user), as the vault's `notches` does.
pub const WHEEL_DELTA: i16 = 120;

/// Characters per `type` batch: small enough that a target application
/// keeps up, large enough that 256 characters take a handful of batches.
pub const TYPE_CHARS_PER_BATCH: usize = 16;

/// Lock keys off at the start of the input, so a `key` action means the
/// same thing whatever state the remote session was left in.
pub fn synchronize() -> FastPathInputEvent {
    FastPathInputEvent::SyncEvent(SynchronizeFlags::empty())
}

fn mouse(flags: PointerFlags, x: u16, y: u16, wheel: i16) -> FastPathInputEvent {
    FastPathInputEvent::MouseEvent(MousePdu {
        flags,
        number_of_wheel_rotation_units: wheel,
        x_position: x,
        y_position: y,
    })
}

fn key(sc: Scancode, release: bool) -> FastPathInputEvent {
    let mut flags = KeyboardFlags::empty();
    if sc.extended {
        flags |= KeyboardFlags::EXTENDED;
    }
    if release {
        flags |= KeyboardFlags::RELEASE;
    }
    FastPathInputEvent::KeyboardEvent(flags, sc.code)
}

fn button_flag(button: Button) -> PointerFlags {
    match button {
        Button::Left => PointerFlags::LEFT_BUTTON,
        Button::Right => PointerFlags::RIGHT_BUTTON,
        Button::Middle => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
    }
}

/// Move, then press and release (twice for a double click, in one batch so
/// the target sees the clicks inside its double-click time).
pub fn click(x: u16, y: u16, button: Button, double: bool) -> Vec<FastPathInputEvent> {
    let b = button_flag(button);
    let mut events = vec![mouse(PointerFlags::MOVE, x, y, 0)];
    for _ in 0..if double { 2 } else { 1 } {
        events.push(mouse(b | PointerFlags::DOWN, x, y, 0));
        events.push(mouse(b, x, y, 0));
    }
    events
}

/// Modifiers down in order, the key down and up, modifiers up in reverse.
pub fn chord(chord: &KeyChord) -> Vec<FastPathInputEvent> {
    let mut events: Vec<FastPathInputEvent> = chord.modifiers.iter().map(|m| key(m.scancode(), false)).collect();
    events.push(key(chord.key, false));
    events.push(key(chord.key, true));
    events.extend(chord.modifiers.iter().rev().map(|m| key(m.scancode(), true)));
    events
}

/// Move, then one wheel event per notch.
pub fn scroll(x: u16, y: u16, notches: i8) -> Vec<FastPathInputEvent> {
    let delta = if notches < 0 { -WHEEL_DELTA } else { WHEEL_DELTA };
    let mut events = vec![mouse(PointerFlags::MOVE, x, y, 0)];
    events.extend((0..notches.unsigned_abs()).map(|_| mouse(PointerFlags::VERTICAL_WHEEL, x, y, delta)));
    events
}

/// Text as Unicode keyboard events: each UTF-16 code unit pressed and
/// released (a character outside the BMP is its surrogate pair), in batches
/// of [`TYPE_CHARS_PER_BATCH`] characters.
pub fn type_text(text: &str) -> Vec<Vec<FastPathInputEvent>> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(TYPE_CHARS_PER_BATCH)
        .map(|chunk| {
            let mut units = [0u16; 2];
            let mut events = Vec::with_capacity(chunk.len() * 4);
            for c in chunk {
                for unit in c.encode_utf16(&mut units).iter() {
                    events.push(FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), *unit));
                    events.push(FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, *unit));
                }
            }
            units = [0; 2];
            std::hint::black_box(&units);
            events
        })
        .collect()
}

/// The batches an action sends; empty for `wait`.
pub fn batches(action: &Action) -> Vec<Vec<FastPathInputEvent>> {
    match action {
        Action::Click { x, y, button, double } => vec![click(*x, *y, *button, *double)],
        Action::Type { text } => type_text(text),
        Action::Key { chord: c } => vec![chord(c)],
        Action::Scroll { x, y, notches } => vec![scroll(*x, *y, *notches)],
        Action::Wait { .. } => Vec::new(),
    }
}

/// Overwrite a batch that carried typed text before it is freed. Same
/// variant, so the code unit's bytes are the ones written; `black_box`
/// keeps the stores from being dropped as dead.
pub fn wipe(events: &mut [FastPathInputEvent]) {
    for e in events.iter_mut() {
        *e = FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), 0);
    }
    std::hint::black_box(events);
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::keys::parse_chord;

    fn keyboard(e: &FastPathInputEvent) -> (u8, bool, bool) {
        match e {
            FastPathInputEvent::KeyboardEvent(f, code) => {
                (*code, f.contains(KeyboardFlags::EXTENDED), f.contains(KeyboardFlags::RELEASE))
            }
            other => panic!("not a key event: {other:?}"),
        }
    }

    #[test]
    fn a_click_moves_then_presses_and_releases() {
        let e = click(412, 220, Button::Left, false);
        assert_eq!(e.len(), 3);
        let FastPathInputEvent::MouseEvent(m) = &e[0] else { panic!() };
        assert_eq!((m.flags, m.x_position, m.y_position), (PointerFlags::MOVE, 412, 220));
        let FastPathInputEvent::MouseEvent(down) = &e[1] else { panic!() };
        assert_eq!(down.flags, PointerFlags::LEFT_BUTTON | PointerFlags::DOWN);
        let FastPathInputEvent::MouseEvent(up) = &e[2] else { panic!() };
        assert_eq!(up.flags, PointerFlags::LEFT_BUTTON);
        assert_eq!((up.x_position, up.y_position), (412, 220));

        let d = click(1, 2, Button::Right, true);
        assert_eq!(d.len(), 5, "move + two press/release pairs");
        let flags: Vec<PointerFlags> =
            d.iter().map(|e| if let FastPathInputEvent::MouseEvent(m) = e { m.flags } else { panic!() }).collect();
        let r = PointerFlags::RIGHT_BUTTON;
        assert_eq!(flags, vec![PointerFlags::MOVE, r | PointerFlags::DOWN, r, r | PointerFlags::DOWN, r]);
        let FastPathInputEvent::MouseEvent(m) = &click(0, 0, Button::Middle, false)[1] else { panic!() };
        assert!(m.flags.contains(PointerFlags::MIDDLE_BUTTON_OR_WHEEL));
    }

    /// Modifiers wrap the key; the extended flag follows the key, on press
    /// and release alike.
    #[test]
    fn a_chord_wraps_the_key_in_its_modifiers() {
        let e: Vec<_> = chord(&parse_chord("ctrl+shift+left").unwrap()).iter().map(keyboard).collect();
        assert_eq!(
            e,
            vec![
                (0x1D, false, false),
                (0x2A, false, false),
                (0x4B, true, false),
                (0x4B, true, true),
                (0x2A, false, true),
                (0x1D, false, true)
            ]
        );
        let e: Vec<_> = chord(&parse_chord("win+r").unwrap()).iter().map(keyboard).collect();
        assert_eq!(e, vec![(0x5B, true, false), (0x13, false, false), (0x13, false, true), (0x5B, true, true)]);
        let e: Vec<_> = chord(&parse_chord("enter").unwrap()).iter().map(keyboard).collect();
        assert_eq!(e, vec![(0x1C, false, false), (0x1C, false, true)]);
        for nav in ["up", "down", "left", "right", "home", "end", "insert", "delete"] {
            assert!(chord(&parse_chord(nav).unwrap()).iter().map(keyboard).all(|(_, ext, _)| ext), "{nav}");
        }
    }

    #[test]
    fn scrolling_sends_one_wheel_event_per_notch() {
        let down = scroll(640, 400, -3);
        assert_eq!(down.len(), 4);
        for e in &down[1..] {
            let FastPathInputEvent::MouseEvent(m) = e else { panic!() };
            assert_eq!((m.flags, m.number_of_wheel_rotation_units), (PointerFlags::VERTICAL_WHEEL, -WHEEL_DELTA));
            assert_eq!((m.x_position, m.y_position), (640, 400));
        }
        let FastPathInputEvent::MouseEvent(up) = &scroll(1, 1, 10)[10] else { panic!() };
        assert_eq!(up.number_of_wheel_rotation_units, WHEEL_DELTA);
        assert_eq!(scroll(1, 1, 0).len(), 1, "zero notches only moves");
    }

    /// `type` is Unicode events, never scancodes: anything the vault lets
    /// through reaches the target, including characters with no US key.
    #[test]
    fn typing_is_unicode_press_and_release() {
        let batches = type_text("aé😀");
        assert_eq!(batches.len(), 1);
        let units: Vec<(u16, bool)> = batches[0]
            .iter()
            .map(|e| match e {
                FastPathInputEvent::UnicodeKeyboardEvent(f, u) => (*u, f.contains(KeyboardFlags::RELEASE)),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            units,
            vec![
                (0x61, false),
                (0x61, true),
                (0xE9, false),
                (0xE9, true),
                (0xD83D, false),
                (0xD83D, true),
                (0xDE00, false),
                (0xDE00, true)
            ]
        );
        let long = type_text(&"x".repeat(40));
        assert_eq!(long.iter().map(Vec::len).collect::<Vec<_>>(), vec![32, 32, 16], "16 characters per batch");
    }

    #[test]
    fn every_action_maps_and_wait_sends_nothing() {
        assert!(batches(&Action::Wait { ms: 10 }).is_empty());
        assert_eq!(batches(&Action::Type { text: Zeroizing::new("hi".into()) })[0].len(), 4);
        assert_eq!(batches(&Action::Key { chord: parse_chord("tab").unwrap() })[0].len(), 2);
    }

    #[test]
    fn a_wiped_batch_holds_no_typed_unit() {
        let mut b = type_text("secret").remove(0);
        wipe(&mut b);
        assert!(b.iter().all(|e| matches!(e, FastPathInputEvent::UnicodeKeyboardEvent(_, 0))));
    }
}
