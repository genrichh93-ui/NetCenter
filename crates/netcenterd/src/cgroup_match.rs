pub(crate) fn normalized_cgroup_path(path: &str) -> Result<String, String> {
    let normalized = path.trim().trim_start_matches('/').trim_end_matches('/');
    if normalized.is_empty() {
        Err("application cgroup path is empty".to_string())
    } else {
        Ok(normalized.to_string())
    }
}

pub(crate) fn cgroup_path_candidates(path: &str) -> Result<Vec<String>, String> {
    let normalized = normalized_cgroup_path(path)?;
    let mut candidates = Vec::new();
    push_precise_cgroup_candidate(&mut candidates, normalized.clone());
    for ancestor in application_cgroup_ancestors(&normalized) {
        push_precise_cgroup_candidate(&mut candidates, ancestor);
    }
    if let Ok(unescaped) = unescape_cgroup_path(&normalized)
        && unescaped != normalized
    {
        push_precise_cgroup_candidate(&mut candidates, unescaped.clone());
        for ancestor in application_cgroup_ancestors(&unescaped) {
            push_precise_cgroup_candidate(&mut candidates, ancestor);
        }
    }
    Ok(candidates)
}

fn push_precise_cgroup_candidate(candidates: &mut Vec<String>, candidate: String) {
    if is_broad_application_cgroup_match(&candidate) {
        return;
    }
    if !candidates.contains(&candidate) {
        candidates.push(candidate);
    }
}

pub(crate) fn application_cgroup_ancestors(path: &str) -> Vec<String> {
    let parts = path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() <= 1 {
        return Vec::new();
    }

    let mut ancestors = Vec::new();
    for level in (1..parts.len()).rev() {
        let ancestor = parts[..level].join("/");
        if ancestor.ends_with("/app.slice") {
            break;
        }
        if ancestor.contains("/app.slice/") {
            ancestors.push(ancestor);
        }
    }
    ancestors
}

pub(crate) fn is_broad_application_cgroup_match(path: &str) -> bool {
    path.ends_with("/app.slice")
}

fn unescape_cgroup_path(path: &str) -> Result<String, String> {
    let bytes = path.as_bytes();
    let mut unescaped = String::with_capacity(path.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&b'x') {
            let Some(hex) = path.get(index + 2..index + 4) else {
                return Err(format!("invalid cgroup escape in {path}"));
            };
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid cgroup escape \\x{hex} in {path}"))?;
            unescaped.push(value as char);
            index += 4;
        } else {
            let Some(character) = path[index..].chars().next() else {
                break;
            };
            unescaped.push(character);
            index += character.len_utf8();
        }
    }

    Ok(unescaped)
}

pub(crate) fn cgroup_level(path: &str) -> Result<usize, String> {
    let level = path.split('/').filter(|part| !part.is_empty()).count();
    if level == 0 {
        Err("application cgroup path is empty".to_string())
    } else {
        Ok(level)
    }
}

pub(crate) fn nft_string_literal(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            _ => escaped.push(character),
        }
    }
    escaped.push('"');
    escaped
}
