//! Cleaning of text and names that come from other people (a group name, a member name, a message). A peer can sign
//! anything the wire allows, up to 64 KiB of name made of stacked marks, right to left overrides, zero width characters
//! or NUL, and the receiving code used to take it over unchanged. This module is the one place that decides what a
//! foreign name or text may contain, so that iOS, the Mac app and Android (which runs this code) show the same thing.
//! Pure functions, no state.
//!
//! Names (`clean_name`, `clean_group_name`, `clean_member_name`): every control character, line and paragraph
//! separators, the bidirectional and invisible format characters (U+200B..U+200F, U+202A..U+202E, U+2060..U+2064,
//! U+2066..U+2069, U+061C, U+FEFF) and the invisible fillers (U+00AD, U+115F, U+1160, U+17B4, U+17B5, U+2800, U+3164, U+FFA0) are dropped, except a zero width joiner between two emoji, which keeps family and
//! profession emoji intact. At most [`MAX_COMBINING_RUN`] combining marks follow one base character, surrounding white
//! space goes, and the rest is cut to [`MAX_NAME_GRAPHEMES`] grapheme clusters and [`MAX_NAME_BYTES`] bytes. A group name
//! that ends up empty becomes [`FALLBACK_GROUP_NAME`], a non empty member name [`FALLBACK_MEMBER_NAME`]. A member name
//! that was empty to begin with stays empty (the creator's row of a Create carries an empty name by design).
//!
//! Text (`clean_text`): NUL and every other control character except the line feed and the tab are dropped and a run of
//! combining marks is bounded like in a name; invisible format characters and fillers that stay in the text do not
//! end a run of marks. Tag characters survive only after a flag base. Bidirectional marks and joiners stay, because they are part of ordinary
//! right to left and emoji text. The length is bounded by the envelope already.
//!
//! What is already stored is not rewritten; only what comes in is cleaned.

use unicode_segmentation::UnicodeSegmentation;

mod marks;

/// Longest name kept, in grapheme clusters.
pub const MAX_NAME_GRAPHEMES: usize = 64;
/// Longest name kept, in UTF-8 bytes (a bound for sequences of emoji joined into one cluster).
pub const MAX_NAME_BYTES: usize = 256;
/// Combining marks kept after one base character.
pub const MAX_COMBINING_RUN: usize = 3;
/// What a group name becomes when nothing is left of it.
pub const FALLBACK_GROUP_NAME: &str = "Group";
/// What a member name becomes when nothing is left of a name that was not empty.
pub const FALLBACK_MEMBER_NAME: &str = "Member";

fn in_ranges(table: &[(u32, u32)], v: u32) -> bool {
    table.binary_search_by(|&(lo, hi)| if v < lo { std::cmp::Ordering::Greater } else if v > hi { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
}

/// A combining mark that counts against [`MAX_COMBINING_RUN`]: general category Mn, Me or Mc, except the variation
/// selectors (an emoji with a keycap or a text style carries them) and the tag characters of flag sequences.
fn is_counted_mark(c: char) -> bool {
    let v = c as u32;
    if matches!(v, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF | 0xE0020..=0xE007F) {
        return false;
    }
    in_ranges(marks::MARK_RANGES, v)
}

/// Bidirectional and invisible format characters a name never keeps.
fn is_invisible_format(v: u32) -> bool {
    matches!(v, 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0x061C | 0xFEFF)
}

/// Fillers that render as nothing (soft hyphen, Hangul fillers, Khmer inherent vowels, blank braille, a half width
/// Hangul filler). A name never keeps them; in text they stay but must not hide a stack of marks from the counter.
fn is_invisible_filler(v: u32) -> bool {
    matches!(v, 0x00AD | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x2800 | 0x3164 | 0xFFA0)
}

/// Characters that draw nothing of their own, so they sit between a base character and its marks without ending the
/// run: variation selectors, tag characters, joiners and the invisible format and filler characters. Without this a
/// zero width space between every three marks would lift the bound.
fn is_transparent(v: u32) -> bool {
    matches!(v, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF | 0xE0020..=0xE007F | 0x200D) || is_invisible_format(v) || is_invisible_filler(v)
}

/// A tag character only means something right after a flag base (U+1F3F4) or another tag; anywhere else it spells
/// invisible text, so it is dropped.
fn drop_stray_tags(chars: impl Iterator<Item = char>) -> Vec<char> {
    let mut out: Vec<char> = Vec::new();
    for c in chars {
        if (0xE0020..=0xE007F).contains(&(c as u32)) {
            let ok = out.last().is_some_and(|&p| p as u32 == 0x1F3F4 || (0xE0020..=0xE007F).contains(&(p as u32)));
            if !ok {
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// An emoji scalar a zero width joiner may sit next to (the plain ASCII digits and signs are in the emoji property
/// because of keycaps, they are not accepted here).
fn is_joinable_emoji(v: u32) -> bool {
    v >= 0x203C && in_ranges(crate::envelope::emoji_ranges(), v)
}

fn joins_emoji_before(v: u32) -> bool {
    is_joinable_emoji(v) || v == 0xFE0F || (0x1F3FB..=0x1F3FF).contains(&v) || (0xE0020..=0xE007F).contains(&v)
}

/// Keep at most [`MAX_COMBINING_RUN`] counted marks in a row.
fn limit_mark_runs(chars: impl Iterator<Item = char>) -> String {
    let mut out = String::new();
    let mut run = 0usize;
    for c in chars {
        if is_counted_mark(c) {
            run += 1;
            if run > MAX_COMBINING_RUN {
                continue;
            }
        } else if !is_transparent(c as u32) {
            run = 0;
        }
        out.push(c);
    }
    out
}

/// Cut `s` to at most `max_graphemes` clusters and `max_bytes` bytes, always at a cluster boundary.
fn truncate_clusters(s: &str, max_graphemes: usize, max_bytes: usize) -> String {
    let mut out = String::new();
    for (i, g) in s.graphemes(true).enumerate() {
        if i >= max_graphemes || out.len() + g.len() > max_bytes {
            break;
        }
        out.push_str(g);
    }
    out
}

/// `raw` without the characters a name never keeps: controls, line and paragraph separators, the invisible and
/// bidirectional format characters, a zero width joiner that does not sit between two emoji.
fn drop_unprintable(raw: &str) -> Vec<char> {
    let chars: Vec<char> = raw.chars().collect();
    let mut kept = Vec::with_capacity(chars.len());
    for (i, &c) in chars.iter().enumerate() {
        let v = c as u32;
        if v == 0x200D {
            let before = i.checked_sub(1).map(|j| chars[j] as u32).is_some_and(joins_emoji_before);
            let after = chars.get(i + 1).map(|&n| n as u32).is_some_and(is_joinable_emoji);
            if before && after {
                kept.push(c);
            }
            continue;
        }
        if c.is_control() || matches!(v, 0x2028 | 0x2029) || is_invisible_format(v) || is_invisible_filler(v) {
            continue;
        }
        kept.push(c);
    }
    kept
}

/// The cleaned form of a foreign name, possibly empty.
pub fn clean_name(raw: &str) -> String {
    let limited = limit_mark_runs(drop_stray_tags(drop_unprintable(raw).into_iter()).into_iter());
    let trimmed = limited.trim_matches(char::is_whitespace);
    let cut = truncate_clusters(trimmed, MAX_NAME_GRAPHEMES, MAX_NAME_BYTES);
    cut.trim_matches(char::is_whitespace).to_string()
}

/// A foreign group name: cleaned, [`FALLBACK_GROUP_NAME`] when nothing is left.
pub fn clean_group_name(raw: &str) -> String {
    let cleaned = clean_name(raw);
    if cleaned.is_empty() { FALLBACK_GROUP_NAME.to_string() } else { cleaned }
}

/// A foreign member name: cleaned; an empty name stays empty, a name that had content but lost all of it becomes
/// [`FALLBACK_MEMBER_NAME`].
pub fn clean_member_name(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let cleaned = clean_name(raw);
    if cleaned.is_empty() { FALLBACK_MEMBER_NAME.to_string() } else { cleaned }
}

/// Foreign message text: no NUL and no control character other than the line feed and the tab, at most
/// [`MAX_COMBINING_RUN`] combining marks in a row.
pub fn clean_text(raw: &str) -> String {
    let plain = |c: char| !(c.is_control() && c != '\n' && c != '\t') && !is_counted_mark(c) && !(0xE0020..=0xE007F).contains(&(c as u32));
    if raw.chars().all(plain) {
        return raw.to_string();
    }
    let kept = drop_stray_tags(raw.chars().filter(|&c| !(c.is_control() && c != '\n' && c != '\t')));
    limit_mark_runs(kept.into_iter())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zalgo(n: usize) -> String {
        let mut s = String::from("H");
        for i in 0..n {
            s.push(char::from_u32(0x300 + (i as u32 % 0x70)).unwrap());
        }
        s.push('i');
        s
    }

    #[test]
    fn stacked_marks_are_cut_to_three_per_base() {
        let cleaned = clean_name(&zalgo(500));
        assert_eq!(cleaned.chars().count(), 1 + MAX_COMBINING_RUN + 1);
        assert!(cleaned.starts_with('H') && cleaned.ends_with('i'));
        assert_eq!(clean_text(&zalgo(500)).chars().count(), 1 + MAX_COMBINING_RUN + 1);
    }

    #[test]
    fn marks_of_real_scripts_survive() {
        for s in ["e\u{301}", "नमस्ते", "ไทย ภาษาไทย น้ำ", "مَرْحَبًا", "שָׁלוֹם", "한국어", "Zoë", "x\u{20DD}"] {
            assert_eq!(clean_name(s), s, "{s}");
            assert_eq!(clean_text(s), s, "{s}");
        }
    }

    #[test]
    fn bidi_and_zero_width_characters_are_dropped_from_names_but_not_from_text() {
        assert_eq!(clean_name("gpj.\u{202E}txt"), "gpj.txt");
        assert_eq!(clean_name("a\u{200B}b\u{200E}c\u{2066}d\u{2069}e\u{FEFF}f\u{061C}g\u{2060}h"), "abcdefgh");
        assert_eq!(clean_text("a\u{202E}b"), "a\u{202E}b");
    }

    #[test]
    fn nul_and_controls_go_and_newline_goes_from_names_only() {
        assert_eq!(clean_name("a\0b\u{7}c\u{85}d\ne\r\u{2028}f"), "abcdef");
        assert_eq!(clean_text("ok\0Rest\u{7}\r\nnext\tcol\u{85}"), "okRest\nnext\tcol");
    }

    #[test]
    fn emoji_keep_their_joiners_and_selectors() {
        for s in ["👨\u{200D}👩\u{200D}👧\u{200D}👦", "👍🏽", "❤\u{FE0F}", "1\u{FE0F}\u{20E3}", "🏳\u{FE0F}\u{200D}🌈", "🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}"] {
            assert_eq!(clean_name(s), s, "{s}");
            assert_eq!(clean_text(s), s, "{s}");
        }
    }

    #[test]
    fn invisible_characters_between_marks_do_not_lift_the_bound() {
        let mut attack = String::new();
        for _ in 0..400 {
            attack.push('a');
            attack.push_str("\u{301}\u{302}\u{303}\u{200B}\u{304}\u{305}\u{306}\u{3164}\u{307}\u{308}\u{309}\u{200E}\u{30A}");
        }
        let t = clean_text(&attack);
        assert!(t.chars().filter(|&c| is_counted_mark(c)).count() <= 400 * MAX_COMBINING_RUN, "{}", t.chars().count());
        let n = clean_name(&attack);
        assert!(n.chars().filter(|&c| is_counted_mark(c)).count() <= MAX_NAME_GRAPHEMES * MAX_COMBINING_RUN);
        assert!(!n.contains('\u{3164}') && !n.contains('\u{200B}'));
        assert_eq!(clean_text("a\u{301}\u{302}\u{303}\u{200B}\u{304}"), "a\u{301}\u{302}\u{303}\u{200B}");
    }

    #[test]
    fn fillers_are_dropped_from_names_and_tags_need_a_flag_base() {
        assert_eq!(clean_name("a\u{AD}b\u{3164}c\u{115F}d\u{2800}e"), "abcde");
        assert_eq!(clean_name("a\u{E0041}\u{E0042}b"), "ab");
        assert_eq!(clean_text("a\u{E0041}b"), "ab");
        assert_eq!(clean_text("a\u{3164}b"), "a\u{3164}b");
    }

    #[test]
    fn a_joiner_between_other_characters_is_dropped() {
        assert_eq!(clean_name("a\u{200D}b"), "ab");
        assert_eq!(clean_name("1\u{200D}2"), "12");
        assert_eq!(clean_name("\u{200D}👍"), "👍");
        assert_eq!(clean_name("👍\u{200D}"), "👍");
    }

    #[test]
    fn long_names_are_cut_at_a_cluster_boundary() {
        assert_eq!(clean_name(&"a".repeat(65_000)).chars().count(), MAX_NAME_GRAPHEMES);
        let cut = clean_name(&"é".repeat(1000));
        assert_eq!(cut.chars().count(), MAX_NAME_GRAPHEMES);
        let family = "👨\u{200D}👩\u{200D}👧\u{200D}👦".repeat(100);
        let c = clean_name(&family);
        assert!(c.len() <= MAX_NAME_BYTES && !c.is_empty());
        assert!(c.graphemes(true).all(|g| g == "👨\u{200D}👩\u{200D}👧\u{200D}👦"));
    }

    #[test]
    fn empty_rest_gets_a_replacement() {
        assert_eq!(clean_group_name("\u{202E}\u{200B}  \0"), FALLBACK_GROUP_NAME);
        assert_eq!(clean_group_name(""), FALLBACK_GROUP_NAME);
        assert_eq!(clean_member_name("\u{200B}\u{200B}"), FALLBACK_MEMBER_NAME);
        assert_eq!(clean_member_name(""), "");
        assert_eq!(clean_group_name("  Team  "), "Team");
    }

    #[test]
    fn cleaning_is_idempotent() {
        for s in [zalgo(50), "a\u{200B}\u{202E}b\0".to_string(), "👨\u{200D}👩".to_string(), "x".repeat(100)] {
            let once = clean_name(&s);
            assert_eq!(clean_name(&once), once);
            let t = clean_text(&s);
            assert_eq!(clean_text(&t), t);
        }
    }
}
