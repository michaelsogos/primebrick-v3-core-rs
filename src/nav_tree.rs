//! nav_tree — the pure tree algebra over module nav nodes (mirror of
//! `@primebrick/core` nav-tree.ts). Port scope: exactly what the sdk nav
//! derivation consumes — the kind guards and `upsert_nav_leaf`. The remaining
//! algebra (filter/sort/flatten/default resolution) is BE/FE territory in the
//! reference architecture and grows here only when a measured consumer needs
//! it — never ahead of a contract surface.
//!
//! Fidelity rules that are contract, not style:
//! - inputs are never mutated — new values are returned along changed paths
//! - object key insertion order mirrors the TS object-literal order
//!   byte-for-byte (the conformance comparison is key-order sensitive)
//! - error messages are byte-exact the reference text — they are measured
//!   golden output, em-dashes included

use crate::Value;

/// Discrimination is the `kind` field, never children sniffing.
pub fn is_nav_group(node: &Value) -> bool {
    node.as_object()
        .and_then(|o| o.get("kind"))
        .and_then(Value::as_str)
        == Some("group")
}

/// A leaf is any node that is not a group — absent kind or explicit "leaf".
pub fn is_nav_leaf(node: &Value) -> bool {
    !is_nav_group(node)
}

fn obj_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

fn obj_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    obj_get(v, key).and_then(Value::as_str)
}

/// The group-materialization factory signature — caller-owned label
/// conventions (core never invents them).
pub type MakeNavGroup<'a> = &'a dyn Fn(&str, &[String]) -> Value;

/// The merge policy applied when the href already exists in the tree.
pub type NavMergeFn<'a> = &'a dyn Fn(&Value, &Value) -> Value;

/// Options of [`upsert_nav_leaf`] — mirror of UpsertNavLeafOpts:
/// `group_path` is the fallback placement (snake_case group ids root-first);
/// `make_group` materializes a missing virtual group (core never invents
/// label conventions — the caller owns them); `merge` is the policy applied
/// when the href already exists anywhere in the tree.
pub struct UpsertNavLeafOpts<'a> {
    pub group_path: Vec<String>,
    pub make_group: Option<MakeNavGroup<'a>>,
    pub merge: Option<NavMergeFn<'a>>,
}

/// Insert-or-merge a leaf into the recursive tree — mirror of upsertNavLeaf
/// (nav-tree.ts:262):
///
/// 1. the leaf's href already exists ANYWHERE in the tree → the leaf merges
///    IN PLACE through `merge` (or is replaced), preserving the authored
///    placement;
/// 2. otherwise the leaf inserts into the group at `group_path` (empty =
///    root), materializing missing virtual groups through `make_group` —
///    appended in insertion order;
/// 3. a path segment colliding with a LEAF id is a structural conflict and
///    throws — a leaf can never become a container.
///
/// Pure: the input tree is never mutated.
pub fn upsert_nav_leaf(
    nodes: &[Value],
    leaf: &Value,
    opts: &UpsertNavLeafOpts,
) -> Result<Vec<Value>, String> {
    // 1 — in-place merge anywhere in the tree.
    fn replace_in(
        scope: &[Value],
        leaf: &Value,
        merge: Option<NavMergeFn>,
        found: &mut bool,
    ) -> Vec<Value> {
        let mut out = Vec::with_capacity(scope.len());
        for node in scope {
            if *found {
                out.push(node.clone());
                continue;
            }
            if is_nav_group(node) {
                let children = obj_get(node, "children")
                    .and_then(Value::as_array)
                    .map(<[Value]>::to_vec)
                    .unwrap_or_default();
                let replaced = replace_in(&children, leaf, merge, found);
                if *found {
                    let mut rebuilt = node.as_object().cloned().unwrap_or_default();
                    rebuilt.insert("children", Value::Array(replaced));
                    out.push(Value::Object(rebuilt));
                } else {
                    out.push(node.clone());
                }
                continue;
            }
            if obj_str(node, "href") == obj_str(leaf, "href") {
                *found = true;
                out.push(match merge {
                    Some(m) => m(node, leaf),
                    None => leaf.clone(),
                });
                continue;
            }
            out.push(node.clone());
        }
        out
    }

    let mut found = false;
    let replaced = replace_in(nodes, leaf, opts.merge, &mut found);
    if found {
        return Ok(replaced);
    }

    // 2 — insert at the fallback path, materializing missing groups.
    fn insert_at(
        scope: &[Value],
        depth: usize,
        leaf: &Value,
        opts: &UpsertNavLeafOpts,
    ) -> Result<Vec<Value>, String> {
        if depth >= opts.group_path.len() {
            let mut out = scope.to_vec();
            out.push(leaf.clone());
            return Ok(out);
        }
        let gid = opts.group_path[depth].as_str();
        let idx = scope.iter().position(|n| obj_str(n, "id") == Some(gid));
        if let Some(idx) = idx {
            let node = &scope[idx];
            if is_nav_leaf(node) {
                return Err(format!(
                    "upsertNavLeaf: group path segment \"{gid}\" collides with a LEAF — \
                     a leaf can never become a container"
                ));
            }
            let children = obj_get(node, "children")
                .and_then(Value::as_array)
                .map(<[Value]>::to_vec)
                .unwrap_or_default();
            let new_children = insert_at(&children, depth + 1, leaf, opts)?;
            let mut out = scope.to_vec();
            let mut rebuilt = node.as_object().cloned().unwrap_or_default();
            rebuilt.insert("children", Value::Array(new_children));
            out[idx] = Value::Object(rebuilt);
            return Ok(out);
        }
        let Some(make_group) = opts.make_group else {
            return Err(format!(
                "upsertNavLeaf: group \"{gid}\" missing at path \"{}\" and no make_group \
                 factory provided — core never invents label conventions, the caller owns them",
                opts.group_path.join("/")
            ));
        };
        let path_slice = &opts.group_path[..depth + 1];
        let materialized = make_group(gid, path_slice);
        let base_children = obj_get(&materialized, "children")
            .and_then(Value::as_array)
            .map(<[Value]>::to_vec)
            .unwrap_or_default();
        let new_children = insert_at(&base_children, depth + 1, leaf, opts)?;
        let mut with_children = materialized.as_object().cloned().unwrap_or_default();
        with_children.insert("children", Value::Array(new_children));
        let mut out = scope.to_vec();
        out.push(Value::Object(with_children));
        Ok(out)
    }

    insert_at(nodes, 0, leaf, opts)
}
