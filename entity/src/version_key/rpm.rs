use super::{VersionKeyError, digits, number, split_optional, tagged_number, tagged_text};

pub(super) fn encode(version: &str) -> Result<Vec<String>, VersionKeyError> {
    let (epoch, evr) = match version.split_once(':') {
        Some((epoch, evr)) if digits(epoch) => (epoch, evr),
        Some(_) => return Err(VersionKeyError::InvalidVersion),
        None => ("0", version),
    };
    let (version, release) = split_optional(evr, '-');
    let mut key = vec![number(epoch)];
    component(version, &mut key)?;
    if let Some(release) = release {
        component(release, &mut key)?;
    }
    Ok(key)
}

fn component(value: &str, key: &mut Vec<String>) -> Result<(), VersionKeyError> {
    if value.is_empty() {
        return Err(VersionKeyError::InvalidVersion);
    }
    let mut bytes = value.as_bytes();
    while let Some((&first, rest)) = bytes.split_first() {
        match first {
            b'~' => key.push("0".into()),
            b'^' => key.push("2".into()),
            b'.' | b'_' | b'+' => {}
            b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' => {
                let numeric = first.is_ascii_digit();
                let len = 1 + rest
                    .iter()
                    .take_while(|b| {
                        if numeric {
                            b.is_ascii_digit()
                        } else {
                            b.is_ascii_alphabetic()
                        }
                    })
                    .count();
                let segment = std::str::from_utf8(&bytes[..len]).expect("ASCII segment");
                key.push(if numeric {
                    tagged_number('4', segment)
                } else {
                    tagged_text('3', segment)
                });
                bytes = &bytes[len..];
                continue;
            }
            _ => return Err(VersionKeyError::InvalidVersion),
        }
        bytes = rest;
    }
    // End of component sorts after tilde and before caret or another segment.
    key.push("1".into());
    Ok(())
}
