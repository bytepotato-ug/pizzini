//! Replays the hand written media vectors (`tests/vectors/attachment_media_vectors.json`, `media_strip_vectors.json`)
//! against `attachment::{media_policy, sniff_refused, safe_mime}`. The byte rules (audio tags, WAV chunks, ISO time
//! and metadata boxes) live in the apps; the reference below is the executable form of the rule text, so the vector
//! file cannot drift from what the rules say. Swift and Kotlin replay the same files against their own code.

use pizzini_client_core::attachment::{media_policy, safe_mime, sniff_refused};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn media_policy_follows_the_vectors() {
    let v = load("attachment_media_vectors.json");
    let rows = v["media_policy"].as_array().unwrap();
    assert!(rows.len() >= 40);
    for r in rows {
        let name = r["filename"].as_str().unwrap();
        assert_eq!(
            media_policy(name).as_str(),
            r["expected"].as_str().unwrap(),
            "{name:?}"
        );
    }
}

#[test]
fn content_sniffing_follows_the_vectors() {
    let v = load("attachment_media_vectors.json");
    let rows = v["sniff_refused"].as_array().unwrap();
    assert!(rows.len() >= 20);
    for r in rows {
        let head = r["head"].as_str().unwrap();
        assert_eq!(
            sniff_refused(&unhex(head)),
            r["expected"].as_bool().unwrap(),
            "{head}"
        );
    }
}

#[test]
fn safe_mime_follows_the_vectors() {
    let v = load("attachment_media_vectors.json");
    let rows = v["safe_mime"].as_array().unwrap();
    assert!(rows.len() >= 20);
    for r in rows {
        let input = r["input"].as_str().unwrap();
        assert_eq!(
            safe_mime(input),
            r["expected"].as_str().unwrap(),
            "{input:?}"
        );
    }
}

#[test]
fn a_hostile_mime_never_reaches_the_system_as_given() {
    for bad in [
        "image/png; charset=binary",
        "text/plain\r\nX: y",
        "../../etc/passwd",
        "a/b c",
        "\u{202e}a/b",
        "a/b\0",
    ] {
        assert_eq!(safe_mime(bad), "application/octet-stream", "{bad:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Reference implementation of the byte rules (not shipped: the apps hold their own copies)
// ---------------------------------------------------------------------------------------------------------------

type Refused = ();

/// MP3 and ADTS AAC: ID3v2 tags in front, then ID3v1 (with an extended `TAG+` block) and APEv2 at the end.
fn strip_id3_ape(d: &[u8]) -> Result<Vec<u8>, Refused> {
    let mut start = 0usize;
    while d[start..].starts_with(b"ID3") {
        let h = &d[start..];
        if h.len() < 10 || h[6..10].iter().any(|b| b & 0x80 != 0) {
            return Err(());
        }
        let size = h[6..10].iter().fold(0usize, |a, b| (a << 7) | *b as usize);
        let len = 10 + size + if h[5] & 0x10 != 0 { 10 } else { 0 };
        if len > h.len() {
            return Err(());
        }
        start += len;
    }
    let mut end = d.len();
    if end - start >= 128 && &d[end - 128..end - 125] == b"TAG" {
        end -= 128;
        if end - start >= 227 && &d[end - 227..end - 223] == b"TAG+" {
            end -= 227;
        }
    }
    if end - start >= 32 && &d[end - 32..end - 24] == b"APETAGEX" {
        let size = u32::from_le_bytes(d[end - 20..end - 16].try_into().unwrap()) as usize;
        let flags = u32::from_le_bytes(d[end - 12..end - 8].try_into().unwrap());
        let total = size + if flags & 0x8000_0000 != 0 { 32 } else { 0 };
        if size < 32 || total > end - start {
            return Err(());
        }
        end -= total;
    }
    Ok(d[start..end].to_vec())
}

/// WAV: keep `fmt `, `data` and `fact` only, rewrite the RIFF size.
fn strip_wav(d: &[u8]) -> Result<Vec<u8>, Refused> {
    if d.len() < 12 || &d[0..4] != b"RIFF" || &d[8..12] != b"WAVE" {
        return Err(());
    }
    let (mut at, mut kept, mut have_fmt, mut have_data) = (12usize, Vec::new(), false, false);
    while at < d.len() {
        if d.len() - at < 8 {
            return Err(());
        }
        let id = &d[at..at + 4];
        let size = u32::from_le_bytes(d[at + 4..at + 8].try_into().unwrap()) as usize;
        let body_end = (at + 8)
            .checked_add(size)
            .filter(|e| *e <= d.len())
            .ok_or(())?;
        let next = body_end + (size & 1).min(d.len() - body_end);
        if matches!(id, b"fmt " | b"data" | b"fact") {
            have_fmt |= id == b"fmt ";
            have_data |= id == b"data";
            kept.extend_from_slice(&d[at..body_end]);
            if size & 1 == 1 {
                kept.push(0);
            }
        }
        at = next;
    }
    if !(have_fmt && have_data) {
        return Err(());
    }
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(4 + kept.len() as u32).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(&kept);
    Ok(out)
}

/// ISO base media: blank `udta`, `meta`, `uuid`, `xml ` in the top level and in `moov`, `trak`, `mdia`, `edts`, and
/// zero the creation and modification times of `mvhd`, `tkhd`, `mdhd`.
fn strip_iso(d: &mut [u8]) -> Result<(), Refused> {
    walk_iso(d, 0, d.len(), 0)
}

fn walk_iso(d: &mut [u8], from: usize, to: usize, depth: usize) -> Result<(), Refused> {
    if depth > 8 {
        return Err(());
    }
    let mut at = from;
    while at < to {
        if to - at < 8 {
            return Err(());
        }
        let size32 = u32::from_be_bytes(d[at..at + 4].try_into().unwrap()) as u64;
        let (header, size) = match size32 {
            0 => (8, (to - at) as u64),
            1 => {
                if to - at < 16 {
                    return Err(());
                }
                (
                    16,
                    u64::from_be_bytes(d[at + 8..at + 16].try_into().unwrap()),
                )
            }
            n => (8, n),
        };
        if size < header as u64 || size > (to - at) as u64 {
            return Err(());
        }
        let (body, end) = (at + header, at + size as usize);
        let ty: [u8; 4] = d[at + 4..at + 8].try_into().unwrap();
        match &ty {
            b"udta" | b"meta" | b"uuid" | b"xml " => {
                d[at + 4..at + 8].copy_from_slice(b"free");
                d[body..end].fill(0);
            }
            b"moov" | b"trak" | b"mdia" | b"edts" => walk_iso(d, body, end, depth + 1)?,
            b"mvhd" | b"tkhd" | b"mdhd" => {
                let n = match d.get(body) {
                    Some(0) => 8,
                    Some(1) => 16,
                    _ => return Err(()),
                };
                if body + 4 + n > end {
                    return Err(());
                }
                d[body + 4..body + 4 + n].fill(0);
            }
            _ => {}
        }
        at = end;
    }
    Ok(())
}

#[test]
fn the_byte_rule_vectors_hold_for_the_reference() {
    let v = load("media_strip_vectors.json");
    let rows = v["vectors"].as_array().unwrap();
    let (mut replayed, mut skipped) = (0, 0);
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let input = unhex(r["input"].as_str().unwrap());
        let result = match r["rule"].as_str().unwrap() {
            "id3_ape" => strip_id3_ape(&input),
            "wav" => strip_wav(&input),
            "iso" => {
                let mut b = input.clone();
                strip_iso(&mut b).map(|_| b)
            }
            // HEIF items are checked by the Android test, which has the only HEIF walker.
            "heif" => {
                assert!(
                    r["refused"].as_bool().unwrap(),
                    "{name}: a HEIF vector must be a refusal"
                );
                skipped += 1;
                continue;
            }
            other => panic!("{name}: unknown rule {other}"),
        };
        replayed += 1;
        if r["refused"].as_bool().unwrap() {
            assert!(result.is_err(), "{name} must be refused");
        } else {
            let want = unhex(r["output"].as_str().unwrap());
            let got = result.unwrap_or_else(|_| panic!("{name} was refused"));
            assert_eq!(got, want, "{name}");
            // A rule never grows a file, and the ISO rule keeps the length (no offset may move).
            assert!(got.len() <= input.len());
            if r["rule"] == "iso" {
                assert_eq!(got.len(), input.len(), "{name}");
            }
        }
    }
    assert!(
        replayed >= 16 && skipped == 2,
        "replayed {replayed}, skipped {skipped}"
    );
}

#[test]
fn a_cut_or_overlong_input_is_refused_not_a_panic() {
    // Every prefix of a valid file either cleans or is refused; none may panic or loop.
    let v = load("media_strip_vectors.json");
    for r in v["vectors"].as_array().unwrap() {
        let input = unhex(r["input"].as_str().unwrap());
        for cut in 0..input.len() {
            let part = &input[..cut];
            match r["rule"].as_str().unwrap() {
                "id3_ape" => drop(strip_id3_ape(part)),
                "wav" => drop(strip_wav(part)),
                "iso" => drop(strip_iso(&mut part.to_vec())),
                _ => {}
            }
        }
    }
}
