//! Syntax of repo paths: collection NSIDs and record keys (atproto NSID and record-key
//! specs), and MST keys (`collection/rkey`, as `@atproto/repo` checks them).

/// An NSID: ASCII, at most 317 characters, at least three `.`-separated segments of
/// 1–63 characters. Authority segments are letters, digits and inner hyphens, the first
/// not starting with a digit; the name segment is a letter followed by letters and
/// digits.
pub fn is_valid_nsid(s: &str) -> bool {
    let segs: Vec<&str> = s.split('.').collect();
    let Some((name, authority)) = segs.split_last() else {
        return false;
    };
    let len_ok = |seg: &&str| (1..=63).contains(&seg.len());
    let authority_ok = |seg: &&str| {
        len_ok(seg)
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !seg.starts_with('-')
            && !seg.ends_with('-')
    };
    s.len() <= 317
        && segs.len() >= 3
        && authority.iter().all(authority_ok)
        && !authority[0].starts_with(|c: char| c.is_ascii_digit())
        && len_ok(name)
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A record key: 1–512 characters from `A-Za-z0-9._:~-`, and not `.` or `..`.
pub fn is_valid_record_key(s: &str) -> bool {
    (1..=512).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:~-".contains(&b))
}

/// An MST key: at most 1024 bytes, exactly one `/` with a non-empty part on each side,
/// each part from `A-Za-z0-9._:~-`. Looser than a repo path (the collection need not be
/// an NSID), matching what other implementations accept when reading a tree.
pub fn is_valid_mst_key(s: &str) -> bool {
    let part_ok = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:~-".contains(&b))
    };
    s.len() <= 1024
        && s.split_once('/')
            .is_some_and(|(c, r)| part_ok(c) && part_ok(r))
}

/// A repo path `collection/rkey`: a valid NSID and a valid record key.
pub fn is_valid_repo_path(collection: &str, rkey: &str) -> bool {
    is_valid_nsid(collection) && is_valid_record_key(rkey)
}
