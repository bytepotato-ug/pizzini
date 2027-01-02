//! What the build accepts as the commit it was made from. Used by `build.rs`.

/// `GIT_SHA` as injected by the release build: the full hex id of a commit.
/// Absent or empty means the build does not say ("unknown").
pub fn git_sha(value: Option<&str>) -> Result<String, String> {
    match value.map(str::trim) {
        None | Some("") | Some("unknown") => Ok("unknown".to_string()),
        Some(v) if v.len() == 40 && v.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(v.to_string()),
        Some(v) => Err(format!("GIT_SHA must be the 40 hex digits of a commit, got {v:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::git_sha;

    #[test]
    fn only_a_full_commit_id_or_nothing_is_accepted() {
        let full = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(git_sha(Some(full)), Ok(full.to_string()));
        assert_eq!(git_sha(None), Ok("unknown".to_string()));
        assert_eq!(git_sha(Some("  ")), Ok("unknown".to_string()));
        for bad in ["12210ca", "HEAD", &full[1..], &format!("{full}0"), &full.replace('0', "g")] {
            assert!(git_sha(Some(bad)).is_err(), "{bad}");
        }
    }
}
