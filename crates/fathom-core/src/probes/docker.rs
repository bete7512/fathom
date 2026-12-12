//! Docker usage through the Engine API (`/system/df`) on the local socket.

use super::item;
use crate::model::*;
use bollard::Docker;
use std::time::Instant;

pub struct DockerInfo {
    pub root_dir: Option<String>,
}

fn connect() -> Result<Docker, String> {
    Docker::connect_with_local_defaults().map_err(|e| e.to_string())
}

/// Docker's data root, so the filesystem walk can exclude it.
pub async fn info() -> DockerInfo {
    let Ok(d) = connect() else { return DockerInfo { root_dir: None } };
    match tokio::time::timeout(std::time::Duration::from_secs(5), d.info()).await {
        Ok(Ok(i)) => DockerInfo { root_dir: i.docker_root_dir },
        _ => DockerInfo { root_dir: None },
    }
}

/// Running containers: id -> name. Empty when Docker is not there.
pub async fn names() -> std::collections::HashMap<String, String> {
    let Ok(d) = connect() else { return Default::default() };
    let list = d.list_containers::<String>(None);
    let Ok(Ok(list)) = tokio::time::timeout(std::time::Duration::from_secs(3), list).await else { return Default::default() };
    list.into_iter()
        .filter_map(|c| Some((c.id?, c.names?.first()?.trim_start_matches('/').to_string())))
        .collect()
}

fn friendly(err: &str) -> ProbeStatus {
    if err.contains("No such file") || err.contains("not found") || err.contains("Connection refused") {
        ProbeStatus::Skipped("Docker is not running or not installed".into())
    } else if err.contains("ermission denied") {
        ProbeStatus::Error(
            "Permission denied on /var/run/docker.sock (add yourself to the docker group, or run a root scan)".into(),
        )
    } else {
        ProbeStatus::Error(err.to_string())
    }
}

fn ts(d: &Option<chrono::DateTime<chrono::Utc>>) -> Option<i64> {
    d.map(|d| d.timestamp())
}

pub async fn probe(root_dir: Option<String>) -> ProbeReport {
    let t = Instant::now();
    let finish = |status, items| ProbeReport {
        id: "docker".into(),
        name: "Docker".into(),
        group: "Docker".into(),
        status,
        items,
        duration_ms: t.elapsed().as_millis() as u64,
    };
    let d = match connect() {
        Ok(d) => d,
        Err(e) => return finish(friendly(&e), vec![]),
    };
    let df = match tokio::time::timeout(std::time::Duration::from_secs(120), d.df()).await {
        Ok(Ok(df)) => df,
        Ok(Err(e)) => return finish(friendly(&e.to_string()), vec![]),
        Err(_) => return finish(ProbeStatus::Error("docker system df timed out".into()), vec![]),
    };
    let root = root_dir.unwrap_or_else(|| "/var/lib/docker".into());
    let mut items = Vec::new();
    let pos = |v: i64| v.max(0) as u64;

    // Images.
    let images = df.images.unwrap_or_default();
    let (mut dang_n, mut dang_b, mut unused_n, mut unused_b) = (0u64, 0u64, 0u64, 0u64);
    let mut unused_list = Vec::new();
    let mut oldest_unused: Option<i64> = None;
    for img in &images {
        let dangling = img.repo_tags.is_empty() || img.repo_tags.iter().all(|t| t == "<none>:<none>");
        let unique = if img.shared_size >= 0 { pos(img.size - img.shared_size) } else { pos(img.size) };
        if img.containers > 0 {
            continue;
        }
        if dangling {
            dang_n += 1;
            dang_b += unique;
        } else {
            unused_n += 1;
            unused_b += unique;
            oldest_unused = Some(oldest_unused.map_or(img.created, |o: i64| o.min(img.created)));
            unused_list.push(serde_json::json!({
                "tags": img.repo_tags, "size": pos(img.size), "unique": unique, "created": img.created
            }));
        }
    }
    unused_list.sort_by_key(|v| std::cmp::Reverse(v["unique"].as_u64().unwrap_or(0)));
    unused_list.truncate(25);
    if dang_n > 0 {
        let mut i = item("docker.images.dangling", format!("{dang_n} dangling images"), Some(format!("{root} (images)")), dang_b);
        i.meta.insert("count".into(), dang_n.into());
        items.push(i);
    }
    if unused_n > 0 {
        let mut i = item("docker.images.unused", format!("{unused_n} images not used by any container"), Some(format!("{root} (images)")), unused_b);
        i.mtime = oldest_unused;
        i.meta.insert("count".into(), unused_n.into());
        i.meta.insert("images".into(), unused_list.into());
        items.push(i);
    }

    // Containers.
    let containers = df.containers.unwrap_or_default();
    let mut stopped = Vec::new();
    let (mut st_n, mut st_b) = (0u64, 0u64);
    let mut containers_total = 0u64;
    for c in &containers {
        let rw = pos(c.size_rw.unwrap_or(0));
        containers_total += rw;
        let running = matches!(c.state.as_deref(), Some("running") | Some("paused") | Some("restarting"));
        if !running {
            st_n += 1;
            st_b += rw;
            stopped.push(serde_json::json!({
                "name": c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string()),
                "image": c.image, "size_rw": rw, "status": c.status, "created": c.created
            }));
        }
    }
    if st_n > 0 {
        let mut i = item("docker.containers.stopped", format!("{st_n} stopped containers"), Some(format!("{root} (containers)")), st_b);
        i.meta.insert("count".into(), st_n.into());
        i.meta.insert("containers".into(), stopped.into());
        items.push(i);
    }

    // Volumes.
    let volumes = df.volumes.unwrap_or_default();
    let (mut uv_n, mut uv_b, mut volumes_total) = (0u64, 0u64, 0u64);
    let mut anon = 0u64;
    let mut uv_list = Vec::new();
    for v in &volumes {
        let Some(u) = &v.usage_data else { continue };
        let size = pos(u.size);
        volumes_total += size;
        if u.ref_count == 0 {
            uv_n += 1;
            uv_b += size;
            let anonymous = v.name.len() == 64 && v.name.chars().all(|c| c.is_ascii_hexdigit());
            if anonymous {
                anon += 1;
            }
            uv_list.push(serde_json::json!({"name": v.name, "size": size, "anonymous": anonymous}));
        }
    }
    if uv_n > 0 {
        uv_list.sort_by_key(|v| std::cmp::Reverse(v["size"].as_u64().unwrap_or(0)));
        uv_list.truncate(25);
        let mut i = item("docker.volumes.unused", format!("{uv_n} volumes not used by any container"), Some(format!("{root}/volumes")), uv_b);
        i.meta.insert("count".into(), uv_n.into());
        i.meta.insert("anonymous".into(), anon.into());
        i.meta.insert("volumes".into(), uv_list.into());
        items.push(i);
    }

    // Build cache.
    let cache = df.build_cache.unwrap_or_default();
    let (mut rec_b, mut use_b, mut rec_n) = (0u64, 0u64, 0u64);
    let mut last_used: Option<i64> = None;
    for c in &cache {
        let size = pos(c.size.unwrap_or(0));
        if c.in_use.unwrap_or(false) || c.shared.unwrap_or(false) {
            use_b += size;
        } else {
            rec_b += size;
            rec_n += 1;
        }
        if let Some(t) = ts(&c.last_used_at) {
            last_used = Some(last_used.map_or(t, |l: i64| l.max(t)));
        }
    }
    if rec_b + use_b > 0 {
        let mut i = item("docker.build_cache", "Build cache", Some(format!("{root} (builder)")), rec_b + use_b);
        i.reclaimable = rec_b;
        i.mtime = last_used;
        i.meta.insert("entries".into(), (cache.len() as u64).into());
        i.meta.insert("reclaimable_entries".into(), rec_n.into());
        i.meta.insert("in_use".into(), use_b.into());
        items.push(i);
    }

    // Total, for reconciling df with the walk (Docker's root is excluded from it).
    let layers = pos(df.layers_size.unwrap_or(0));
    let total = layers + containers_total + volumes_total + rec_b + use_b;
    let mut t_item = item("docker.total", "Total Docker usage", Some(root.clone()), total);
    t_item.reclaimable = 0;
    t_item.meta.insert("images".into(), layers.into());
    t_item.meta.insert("containers".into(), containers_total.into());
    t_item.meta.insert("volumes".into(), volumes_total.into());
    t_item.meta.insert("build_cache".into(), (rec_b + use_b).into());
    t_item.meta.insert("image_count".into(), (images.len() as u64).into());
    t_item.meta.insert("root_dir".into(), root.into());
    items.push(t_item);

    finish(ProbeStatus::Ok, items)
}
