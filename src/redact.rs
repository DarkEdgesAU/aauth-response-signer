//! Removing fields from a JSON body, for a route that redacts. The same `remove` operation the Lua library and the JavaScript copy do,
//! held to the shared cases (`vectors/body-cases.json`, taken from `api/test/flowBodyCases.json`). Key order and the text of numbers are kept.
use serde_json::Value;

/// Removes every place a path names. A path is dot separated: a key, an array index, or `*` for every key or element.
pub fn remove_paths(body: &[u8], paths: &[String]) -> Result<Vec<u8>, String> {
    let mut value: Value = serde_json::from_slice(body).map_err(|e| format!("the body is not JSON: {e}"))?;
    for path in paths {
        let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() { return Err("an empty path".into()); }
        remove(&mut value, &segs);
    }
    serde_json::to_vec(&value).map_err(|e| e.to_string())
}

fn remove(node: &mut Value, segs: &[&str]) {
    let (seg, rest) = (segs[0], &segs[1..]);
    match node {
        Value::Object(map) => {
            if seg == "*" {
                if rest.is_empty() { map.clear(); } else { for child in map.values_mut() { remove(child, rest); } }
            } else if rest.is_empty() {
                map.shift_remove(seg);
            } else if let Some(child) = map.get_mut(seg) {
                remove(child, rest);
            }
        }
        Value::Array(items) => {
            if seg == "*" {
                if rest.is_empty() { items.clear(); } else { for child in items.iter_mut() { remove(child, rest); } }
            } else if let Ok(index) = seg.parse::<usize>() {
                if index < items.len() { if rest.is_empty() { items.remove(index); } else { remove(&mut items[index], rest); } }
            }
        }
        _ => {}
    }
}
