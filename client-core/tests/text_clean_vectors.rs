//! Vectors of the cleaning of foreign names and text (`text_clean`). `text_clean.json` is WRITTEN by this test
//! (`PIZZINI_RECORD_VECTORS=1 cargo test -p pizzini-client-core --test text_clean_vectors`); the Swift implementation
//! replays it. Inputs and outputs are hex of UTF-8, `fn` is one of `name`, `group_name`, `member_name`, `text`.

use pizzini_client_core::text_clean::{clean_group_name, clean_member_name, clean_name, clean_text};
use serde_json::{json, Value};

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

fn marks(base: &str, n: u32) -> String {
    let mut s = base.to_string();
    for i in 0..n {
        s.push(char::from_u32(0x300 + i % 0x70).unwrap());
    }
    s
}

fn cases() -> Vec<(&'static str, &'static str, String)> {
    vec![
        ("plain_name", "name", "Alice".into()),
        ("trimmed_name", "name", "  Alice \n".into()),
        ("nul_in_name", "name", "Al\0ice".into()),
        ("control_and_newline_in_name", "name", "A\u{7}l\ni\u{85}c\re\u{2028}".into()),
        ("rlo_in_name", "name", "gpj.\u{202E}txt".into()),
        ("bidi_isolates_in_name", "name", "a\u{2066}b\u{2067}c\u{2068}d\u{2069}e\u{061C}f".into()),
        ("zero_width_in_name", "name", "a\u{200B}b\u{200C}c\u{200D}d\u{200E}e\u{200F}f\u{2060}g\u{2064}h\u{FEFF}i".into()),
        ("zalgo_name", "name", marks("Zalgo", 200)),
        ("three_marks_kept", "name", "e\u{301}\u{302}\u{303}".into()),
        ("four_marks_cut", "name", "e\u{301}\u{302}\u{303}\u{304}".into()),
        ("marks_after_each_base", "name", "a\u{301}\u{302}\u{303}\u{304}b\u{301}\u{302}\u{303}\u{304}".into()),
        ("long_name_ascii", "name", "x".repeat(200)),
        ("long_name_clusters", "name", "e\u{301}".repeat(100)),
        ("long_name_family_emoji", "name", "👨\u{200D}👩\u{200D}👧\u{200D}👦".repeat(100)),
        ("empty_name", "name", String::new()),
        ("only_invisible_name", "name", "\u{202E}\u{200B} \0".into()),
        ("family_emoji_kept", "name", "👨\u{200D}👩\u{200D}👧\u{200D}👦".into()),
        ("skin_tone_and_selector_kept", "name", "👍🏽❤\u{FE0F}".into()),
        ("keycap_kept", "name", "1\u{FE0F}\u{20E3}".into()),
        ("flag_tag_sequence_kept", "name", "🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}".into()),
        ("joiner_between_letters_dropped", "name", "a\u{200D}b".into()),
        ("joiner_between_digits_dropped", "name", "1\u{200D}2".into()),
        ("devanagari_kept", "name", "नमस्ते".into()),
        ("thai_kept", "name", "ภาษาไทย น้ำ".into()),
        ("arabic_with_harakat_kept", "name", "مَرْحَبًا".into()),
        ("hebrew_niqqud_kept", "name", "שָׁלוֹם".into()),
        ("group_name_empty_gets_fallback", "group_name", "\u{200B}\u{202E}".into()),
        ("group_name_plain", "group_name", " Team ".into()),
        ("member_name_empty_stays_empty", "member_name", String::new()),
        ("member_name_invisible_gets_fallback", "member_name", "\u{200B}".into()),
        ("member_name_plain", "member_name", "Bob".into()),
        ("text_plain", "text", "Hello\nworld\tok".into()),
        ("text_nul_cut_out", "text", "ok\0Rest".into()),
        ("text_controls_dropped", "text", "a\u{7}b\r\nc\u{85}d".into()),
        ("text_bidi_and_zero_width_kept", "text", "a\u{202E}b\u{200B}c\u{200D}d".into()),
        ("text_zalgo", "text", marks("Hi", 300)),
        ("name_fillers_dropped", "name", "a\u{AD}b\u{3164}c\u{115F}d\u{2800}e".into()),
        ("name_stray_tag_dropped", "name", "a\u{E0041}\u{E0042}b".into()),
        ("text_stray_tag_dropped", "text", "a\u{E0041}b".into()),
        ("text_marks_split_by_invisibles", "text", "a\u{301}\u{302}\u{303}\u{200B}\u{304}\u{305}\u{3164}\u{306}\u{307}\u{200E}\u{308}".into()),
        ("name_marks_split_by_invisibles", "name", "a\u{301}\u{302}\u{303}\u{200B}\u{304}\u{305}\u{3164}\u{306}\u{307}\u{200E}\u{308}".into()),
        ("text_emoji_kept", "text", "👨\u{200D}👩\u{200D}👧 👍🏽 1\u{FE0F}\u{20E3}".into()),
    ]
}

fn run(f: &str, input: &str) -> String {
    match f {
        "name" => clean_name(input),
        "group_name" => clean_group_name(input),
        "member_name" => clean_member_name(input),
        "text" => clean_text(input),
        _ => unreachable!(),
    }
}

fn vectors() -> Value {
    let list: Vec<Value> = cases().into_iter().map(|(name, f, input)| json!({"name": name, "fn": f, "in": hex(&input), "out": hex(&run(f, &input))})).collect();
    json!({ "limits": { "max_name_graphemes": 64, "max_name_bytes": 256, "max_combining_run": 3, "fallback_group_name": "Group", "fallback_member_name": "Member" }, "cases": list })
}

#[test]
fn the_vectors_are_recorded_and_stable() {
    let fresh = vectors();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/text_clean.json");
    if std::env::var("PIZZINI_RECORD_VECTORS").is_ok() {
        std::fs::write(&path, serde_json::to_string_pretty(&fresh).unwrap() + "\n").unwrap();
        return;
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("text_clean.json: record it with PIZZINI_RECORD_VECTORS=1")).unwrap();
    assert_eq!(fresh, committed, "the cleaning changed: re-record with PIZZINI_RECORD_VECTORS=1 and review the diff (the Swift side replays this file)");
}

#[test]
fn the_recorded_expectations_hold_by_construction() {
    let get = |n: &str| cases().into_iter().find(|c| c.0 == n).map(|c| run(c.1, &c.2)).unwrap();
    assert_eq!(get("nul_in_name"), "Alice");
    assert_eq!(get("rlo_in_name"), "gpj.txt");
    assert_eq!(get("four_marks_cut"), "e\u{301}\u{302}\u{303}");
    assert_eq!(get("text_nul_cut_out"), "okRest");
    assert_eq!(get("long_name_ascii").len(), 64);
    assert_eq!(get("member_name_empty_stays_empty"), "");
    assert_eq!(get("only_invisible_name"), "");
}
