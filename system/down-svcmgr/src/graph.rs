//! Static dependency DAG builder, Kahn topological sort, and cycle/blocked classification.

use std::collections::{HashMap, VecDeque};

use down_runtime::error::{DownError, Result};

use crate::manifest::{InvalidManifest, ServiceManifest};

pub const MAX_UNITS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeIssue {
    InvalidManifest(String),
    MissingDependency(String),
    CycleMember,
    BlockedByInvalidDependency(String),
    DuplicateManagedSocket(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedWant {
    pub unit_id: String,
    pub target_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedUnit {
    pub unit_id: String,
    pub issue: NodeIssue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyGraph {
    /// All launchable valid units in deterministic topological startup order (Tier 0 first).
    launch_order: Vec<String>,
    /// Exact reverse order for graceful shutdown (consumers first, providers last).
    shutdown_order: Vec<String>,
    /// Rejected / invalid / missing-dep / cyclic / blocked units.
    rejected: Vec<RejectedUnit>,
    /// Active `WANTS` warnings emitted during validation.
    skipped_wants: Vec<SkippedWant>,
    /// Map unit ID -> index inside `launch_order`.
    launch_index: HashMap<String, usize>,
    /// Forward hard dependents (`dep -> dependents`) among valid units.
    hard_dependents: Vec<Vec<String>>,
    /// Forward soft dependents (`want_target -> active_wanters`) among valid units.
    soft_dependents: Vec<Vec<String>>,
    /// Active valid `WANTS` per unit in `launch_order`.
    active_wants: Vec<Vec<String>>,
}

impl DependencyGraph {
    pub fn build(valid: &[ServiceManifest], invalid: &[InvalidManifest]) -> Result<Self> {
        let mut sorted_valid: Vec<&ServiceManifest> = valid.iter().collect();
        sorted_valid.sort_by(|a, b| a.service_id.cmp(&b.service_id));
        sorted_valid.dedup_by(|a, b| a.service_id == b.service_id);

        if sorted_valid.len() > MAX_UNITS {
            return Err(DownError::LimitExceeded {
                what: "service units",
                actual: sorted_valid.len(),
                limit: MAX_UNITS,
            });
        }

        let n = sorted_valid.len();
        let mut valid_idx: HashMap<&str, usize> = HashMap::with_capacity(n);
        for (i, m) in sorted_valid.iter().enumerate() {
            valid_idx.insert(m.service_id.as_str(), i);
        }

        let mut invalid_map: HashMap<&str, &str> = HashMap::new();
        for inv in invalid {
            if let Some(id) = &inv.unit_id {
                invalid_map.insert(id.as_str(), inv.error.as_str());
            }
        }

        let mut issues: Vec<Option<NodeIssue>> = vec![None; n];

        // Step 1: Classify missing hard dependencies and direct hard dependencies on invalid manifests.
        for (u, m) in sorted_valid.iter().enumerate() {
            let mut deps: Vec<&str> = m.depends_on.iter().map(String::as_str).collect();
            deps.sort_unstable();
            for dep in deps {
                if !valid_idx.contains_key(dep) {
                    if invalid_map.contains_key(dep) {
                        issues[u] = Some(NodeIssue::BlockedByInvalidDependency(dep.to_string()));
                    } else {
                        issues[u] = Some(NodeIssue::MissingDependency(dep.to_string()));
                    }
                    break;
                }
            }
        }

        // Step 2: Bitmask transitive reachability & Kahn pass 1 over all present valid ordering edges
        // (DEPENDS_ON union present valid WANTS).
        let mut reach = [0u64; MAX_UNITS];
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut in_degree = vec![0usize; n];

        for (u, m) in sorted_valid.iter().enumerate() {
            let mut ordering_deps: Vec<usize> = Vec::new();
            for dep in m.depends_on.iter().chain(m.wants.iter()) {
                if let Some(&d_idx) = valid_idx.get(dep.as_str())
                    && !ordering_deps.contains(&d_idx)
                {
                    ordering_deps.push(d_idx);
                }
            }
            ordering_deps.sort_unstable();
            for d_idx in ordering_deps {
                reach[u] |= 1u64 << d_idx;
                adj[d_idx].push(u);
                in_degree[u] += 1;
            }
        }
        for neighbors in &mut adj {
            neighbors.sort_unstable();
        }

        for k in 0..n {
            let bit_k = 1u64 << k;
            let row_k = reach[k];
            for r in reach.iter_mut().take(n) {
                if (*r & bit_k) != 0 {
                    *r |= row_k;
                }
            }
        }

        let mut queue = VecDeque::new();
        let mut rem_deg = in_degree.clone();
        for (u, &deg) in rem_deg.iter().enumerate() {
            if deg == 0 {
                queue.push_back(u);
            }
        }
        while let Some(d) = queue.pop_front() {
            for &u in &adj[d] {
                rem_deg[u] -= 1;
                if rem_deg[u] == 0 {
                    queue.push_back(u);
                }
            }
        }

        // Step 3: Nodes stuck in Kahn pass 1 whose self-reachability bit is set are exact CycleMembers.
        for (u, &deg) in rem_deg.iter().enumerate() {
            if deg > 0 && (reach[u] & (1u64 << u)) != 0 {
                issues[u] = Some(NodeIssue::CycleMember);
            }
        }

        // Step 3b: Reject conflicting duplicate MANAGED_SOCKET declarations deterministically
        // using canonical socket leaf names (independent of `;parameter` ordering).
        // Claims from invalid manifests and from earlier units with graph errors (missing deps,
        // cycles, or multi-socket partial conflicts) remain reserved so an invalid declaration
        // never allows another service to silently acquire ownership of the same socket path.
        let mut claimed_by_invalid: HashMap<&str, &str> = HashMap::new();
        for inv in invalid {
            let owner = inv.unit_id.as_deref().unwrap_or("<invalid>");
            for raw in &inv.claimed_sockets {
                if let Some(sock_name) = raw.strip_prefix("/run/down/") {
                    claimed_by_invalid.entry(sock_name).or_insert(owner);
                }
            }
        }

        let mut claimed_sockets: HashMap<&str, usize> = HashMap::new();
        for (u, m) in sorted_valid.iter().enumerate() {
            let mut conflict: Option<String> = None;
            for sock_name in m.managed_socket_filenames() {
                if let Some(&inv_owner) = claimed_by_invalid.get(sock_name) {
                    conflict = Some(format!(
                        "/run/down/{sock_name} (also declared by invalid manifest '{inv_owner}')"
                    ));
                    break;
                }
                if let Some(&owner_u) = claimed_sockets.get(sock_name)
                    && owner_u != u
                {
                    conflict = Some(format!(
                        "/run/down/{sock_name} (already claimed by '{}')",
                        sorted_valid[owner_u].service_id
                    ));
                    break;
                }
            }
            for sock_name in m.managed_socket_filenames() {
                claimed_sockets.entry(sock_name).or_insert(u);
            }
            if issues[u].is_none()
                && let Some(detail) = conflict
            {
                issues[u] = Some(NodeIssue::DuplicateManagedSocket(detail));
            }
        }

        // Step 4: Transitively propagate hard-dependency blockers across DEPENDS_ON edges.
        let mut changed = true;
        while changed {
            changed = false;
            for (u, m) in sorted_valid.iter().enumerate() {
                if issues[u].is_some() {
                    continue;
                }
                let mut deps: Vec<&str> = m.depends_on.iter().map(String::as_str).collect();
                deps.sort_unstable();
                for dep in deps {
                    if let Some(&d_idx) = valid_idx.get(dep)
                        && issues[d_idx].is_some()
                    {
                        issues[u] = Some(NodeIssue::BlockedByInvalidDependency(dep.to_string()));
                        changed = true;
                        break;
                    }
                }
            }
        }

        // Step 5: Collect rejected nodes, detach WANTS pointing to missing/rejected units,
        // and compute deterministic Kahn topological order over valid independent subgraphs.
        let mut rejected = Vec::new();
        for inv in invalid {
            if let Some(id) = &inv.unit_id {
                rejected.push(RejectedUnit {
                    unit_id: id.clone(),
                    issue: NodeIssue::InvalidManifest(inv.error.clone()),
                });
            }
        }
        for (u, m) in sorted_valid.iter().enumerate() {
            if let Some(issue) = &issues[u] {
                rejected.push(RejectedUnit {
                    unit_id: m.service_id.clone(),
                    issue: issue.clone(),
                });
            }
        }
        rejected.sort_by(|a, b| a.unit_id.cmp(&b.unit_id));

        let mut skipped_wants = Vec::new();
        let mut active_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut active_in = vec![0usize; n];
        let mut valid_wants_for_u: Vec<Vec<String>> = vec![Vec::new(); n];

        for (u, m) in sorted_valid.iter().enumerate() {
            if issues[u].is_some() {
                continue;
            }
            let mut edges: Vec<usize> = Vec::new();
            for dep in &m.depends_on {
                if let Some(&d_idx) = valid_idx.get(dep.as_str()) {
                    edges.push(d_idx);
                }
            }
            for want in &m.wants {
                match valid_idx.get(want.as_str()).copied() {
                    Some(w_idx) if issues[w_idx].is_none() => {
                        valid_wants_for_u[u].push(want.clone());
                        if !edges.contains(&w_idx) {
                            edges.push(w_idx);
                        }
                    }
                    Some(w_idx) => {
                        let reason = issues[w_idx]
                            .as_ref()
                            .map(|issue| format!("{issue:?}"))
                            .unwrap_or_else(|| "rejected target unit".to_string());
                        skipped_wants.push(SkippedWant {
                            unit_id: m.service_id.clone(),
                            target_id: want.clone(),
                            reason,
                        });
                    }
                    None => {
                        let reason = invalid_map
                            .get(want.as_str())
                            .map(|err| format!("invalid manifest: {err}"))
                            .unwrap_or_else(|| "missing unit".to_string());
                        skipped_wants.push(SkippedWant {
                            unit_id: m.service_id.clone(),
                            target_id: want.clone(),
                            reason,
                        });
                    }
                }
            }
            edges.sort_unstable();
            for d_idx in edges {
                active_adj[d_idx].push(u);
                active_in[u] += 1;
            }
        }
        for neighbors in &mut active_adj {
            neighbors.sort_unstable();
        }

        let mut active_q = VecDeque::new();
        for (u, m) in sorted_valid.iter().enumerate() {
            if issues[u].is_none() && active_in[u] == 0 {
                let _ = m;
                active_q.push_back(u);
            }
        }

        let mut launch_indices_orig = Vec::new();
        while let Some(d) = active_q.pop_front() {
            launch_indices_orig.push(d);
            for &u in &active_adj[d] {
                active_in[u] -= 1;
                if active_in[u] == 0 {
                    active_q.push_back(u);
                }
            }
        }

        let mut launch_order = Vec::with_capacity(launch_indices_orig.len());
        let mut launch_index = HashMap::with_capacity(launch_indices_orig.len());
        let mut active_wants = Vec::with_capacity(launch_indices_orig.len());

        for (pos, &orig_u) in launch_indices_orig.iter().enumerate() {
            let id = sorted_valid[orig_u].service_id.clone();
            launch_index.insert(id.clone(), pos);
            launch_order.push(id);
            active_wants.push(std::mem::take(&mut valid_wants_for_u[orig_u]));
        }

        let mut shutdown_order = launch_order.clone();
        shutdown_order.reverse();

        let mut hard_dependents = vec![Vec::new(); launch_order.len()];
        let mut soft_dependents = vec![Vec::new(); launch_order.len()];
        for (pos, &orig_u) in launch_indices_orig.iter().enumerate() {
            let u_id = &launch_order[pos];
            for dep in &sorted_valid[orig_u].depends_on {
                if let Some(&dep_pos) = launch_index.get(dep.as_str()) {
                    hard_dependents[dep_pos].push(u_id.clone());
                }
            }
            for want in &active_wants[pos] {
                if let Some(&want_pos) = launch_index.get(want.as_str()) {
                    soft_dependents[want_pos].push(u_id.clone());
                }
            }
        }

        Ok(Self {
            launch_order,
            shutdown_order,
            rejected,
            skipped_wants,
            launch_index,
            hard_dependents,
            soft_dependents,
            active_wants,
        })
    }

    pub fn launch_order(&self) -> &[String] {
        &self.launch_order
    }

    pub fn shutdown_order(&self) -> &[String] {
        &self.shutdown_order
    }

    pub fn rejected(&self) -> &[RejectedUnit] {
        &self.rejected
    }

    pub fn skipped_wants(&self) -> &[SkippedWant] {
        &self.skipped_wants
    }

    pub fn contains_valid(&self, service_id: &str) -> bool {
        self.launch_index.contains_key(service_id)
    }

    pub fn hard_dependents(&self, service_id: &str) -> &[String] {
        self.launch_index
            .get(service_id)
            .map(|&idx| self.hard_dependents[idx].as_slice())
            .unwrap_or(&[])
    }

    pub fn soft_dependents(&self, service_id: &str) -> &[String] {
        self.launch_index
            .get(service_id)
            .map(|&idx| self.soft_dependents[idx].as_slice())
            .unwrap_or(&[])
    }

    pub fn active_wants(&self, service_id: &str) -> &[String] {
        self.launch_index
            .get(service_id)
            .map(|&idx| self.active_wants[idx].as_slice())
            .unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ReadinessMode, RestartPolicy};
    use std::path::PathBuf;

    fn mk_manifest(id: &str, depends_on: &[&str], wants: &[&str]) -> ServiceManifest {
        ServiceManifest {
            service_id: id.to_string(),
            exec: "/bin/true".to_string(),
            arguments: Vec::new(),
            readiness_mode: ReadinessMode::None,
            depends_on: depends_on.iter().map(|s| s.to_string()).collect(),
            wants: wants.iter().map(|s| s.to_string()).collect(),
            required: false,
            start_timeout_ms: 5000,
            stop_timeout_ms: 2000,
            restart_policy: RestartPolicy::OnFailure,
            restart_limit: 5,
            restart_window_secs: 30,
            restart_delay_ms: 250,
            user: "root".to_string(),
            group: "root".to_string(),
            uid: 0,
            gid: 0,
            supplementary_gids: vec![0],
            managed_sockets: Vec::new(),
            managed_socket_specs: Vec::new(),
        }
    }

    #[test]
    fn sorts_independent_subgraphs_and_reverse_shutdown_order() {
        let manifests = vec![
            mk_manifest("ui", &["logd", "displayd"], &["netd"]),
            mk_manifest("displayd", &["logd"], &[]),
            mk_manifest("netd", &["logd"], &[]),
            mk_manifest("logd", &[], &[]),
            mk_manifest("standalone", &[], &[]),
        ];

        let dag = DependencyGraph::build(&manifests, &[]).unwrap();
        assert!(dag.rejected().is_empty());
        assert_eq!(dag.launch_order().len(), 5);
        assert_eq!(dag.launch_order()[0], "logd");
        let ui_pos = dag.launch_order().iter().position(|s| s == "ui").unwrap();
        let disp_pos = dag
            .launch_order()
            .iter()
            .position(|s| s == "displayd")
            .unwrap();
        let net_pos = dag.launch_order().iter().position(|s| s == "netd").unwrap();
        assert!(ui_pos > disp_pos && ui_pos > net_pos);
        assert_eq!(
            dag.shutdown_order().last().map(String::as_str),
            Some("logd")
        );
        assert_eq!(dag.hard_dependents("displayd"), &["ui"]);
        assert_eq!(dag.soft_dependents("netd"), &["ui"]);
    }

    #[test]
    fn separates_cycle_members_from_blocked_downstream_and_independent_valid_units() {
        let manifests = vec![
            mk_manifest("cyc-a", &["cyc-b"], &[]),
            mk_manifest("cyc-b", &["cyc-a"], &[]),
            mk_manifest("downstream", &["cyc-a"], &[]),
            mk_manifest("soft-wanter", &["logd"], &["cyc-a", "missing-opt"]),
            mk_manifest("missing-hard", &["does-not-exist"], &[]),
            mk_manifest("logd", &[], &[]),
        ];
        let invalid = vec![InvalidManifest::new(
            Some("bad-unit".to_string()),
            PathBuf::from("/etc/down/services/bad-unit.service"),
            "syntax error".to_string(),
        )];
        let mut manifests = manifests;
        manifests.push(mk_manifest("hard-on-bad", &["bad-unit"], &[]));

        let dag = DependencyGraph::build(&manifests, &invalid).unwrap();

        assert_eq!(dag.launch_order(), &["logd", "soft-wanter"]);
        assert_eq!(dag.skipped_wants().len(), 2);
        assert!(dag.active_wants("soft-wanter").is_empty());

        let issue_of = |id: &str| {
            dag.rejected()
                .iter()
                .find(|r| r.unit_id == id)
                .map(|r| &r.issue)
        };
        assert_eq!(issue_of("cyc-a"), Some(&NodeIssue::CycleMember));
        assert_eq!(issue_of("cyc-b"), Some(&NodeIssue::CycleMember));
        assert_eq!(
            issue_of("downstream"),
            Some(&NodeIssue::BlockedByInvalidDependency("cyc-a".to_string()))
        );
        assert_eq!(
            issue_of("missing-hard"),
            Some(&NodeIssue::MissingDependency("does-not-exist".to_string()))
        );
        assert_eq!(
            issue_of("hard-on-bad"),
            Some(&NodeIssue::BlockedByInvalidDependency(
                "bad-unit".to_string()
            ))
        );
        assert!(matches!(
            issue_of("bad-unit"),
            Some(NodeIssue::InvalidManifest(_))
        ));
    }

    #[test]
    fn detects_self_loop_and_mixed_depends_wants_cycle() {
        let manifests = vec![
            mk_manifest("self-loop", &["self-loop"], &[]),
            mk_manifest("mix-a", &["mix-b"], &[]),
            mk_manifest("mix-b", &[], &["mix-a"]),
            mk_manifest("healthy", &[], &[]),
        ];

        let dag = DependencyGraph::build(&manifests, &[]).unwrap();
        assert_eq!(dag.launch_order(), &["healthy"]);
        for id in &["self-loop", "mix-a", "mix-b"] {
            assert!(
                dag.rejected()
                    .iter()
                    .any(|r| r.unit_id == *id && r.issue == NodeIssue::CycleMember),
                "expected {id} to be CycleMember"
            );
        }
    }

    #[test]
    fn rejects_duplicate_managed_socket_claims_and_propagates_hard_blockers() {
        let mut alpha = mk_manifest("alpha", &[], &[]);
        alpha.managed_sockets = vec!["/run/down/shared.sock".to_string()];

        let mut beta = mk_manifest("beta", &[], &[]);
        beta.managed_sockets = vec!["/run/down/shared.sock".to_string()];

        let dependent = mk_manifest("beta-child", &["beta"], &[]);
        let unrelated = mk_manifest("gamma", &[], &[]);

        let dag = DependencyGraph::build(&[beta, dependent, alpha, unrelated], &[]).unwrap();
        assert_eq!(dag.launch_order(), &["alpha", "gamma"]);
        assert!(dag.rejected().iter().any(|r| {
            r.unit_id == "beta" && matches!(r.issue, NodeIssue::DuplicateManagedSocket(_))
        }));
        assert!(dag.rejected().iter().any(|r| {
            r.unit_id == "beta-child"
                && r.issue == NodeIssue::BlockedByInvalidDependency("beta".to_string())
        }));
    }

    #[test]
    fn detects_duplicate_sockets_across_parameters_ordering_multi_socket_and_invalid_manifests() {
        use crate::manifest::{
            ManagedSocket, ManagedSocketType, ManifestPolicy, SocketBindMode, SocketMode,
            discover_services,
        };
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let mk_mgr_sock = |path: &str,
                           st: ManagedSocketType,
                           mode: SocketMode,
                           group: Option<&str>,
                           gid: Option<u32>,
                           backlog: Option<u32>,
                           passcred: Option<bool>| ManagedSocket {
            path: path.to_string(),
            filename: path.strip_prefix("/run/down/").unwrap().to_string(),
            socket_type: Some(st),
            bind_mode: SocketBindMode::Manager,
            mode,
            group: group.map(ToString::to_string),
            gid,
            backlog,
            passcred,
        };

        // 1) Same path with DIFFERENT parameters & DIFFERENT parameter order across multi-socket services!
        let mut s_alpha = mk_manifest("alpha", &[], &[]);
        s_alpha.readiness_mode = ReadinessMode::Notify;
        s_alpha.user = "nobody".into();
        s_alpha.uid = 65534;
        s_alpha.managed_sockets = vec![
            "/run/down/first.sock".into(),
            "/run/down/shared.sock".into(),
        ];
        s_alpha.managed_socket_specs = vec![
            mk_mgr_sock(
                "/run/down/first.sock",
                ManagedSocketType::Seqpacket,
                SocketMode::Mode0600,
                None,
                None,
                Some(32),
                None,
            ),
            mk_mgr_sock(
                "/run/down/shared.sock",
                ManagedSocketType::Dgram,
                SocketMode::Mode0660,
                Some("clients"),
                Some(100),
                None,
                Some(true),
            ),
        ];

        let mut s_beta = mk_manifest("beta", &[], &[]);
        s_beta.readiness_mode = ReadinessMode::Notify;
        s_beta.user = "nobody".into();
        s_beta.uid = 65534;
        s_beta.managed_sockets = vec![
            "/run/down/shared.sock".into(),
            "/run/down/beta-only.sock".into(),
        ];
        s_beta.managed_socket_specs = vec![
            mk_mgr_sock(
                "/run/down/shared.sock",
                ManagedSocketType::Stream,
                SocketMode::Mode0600,
                None,
                None,
                Some(16),
                None,
            ),
            mk_mgr_sock(
                "/run/down/beta-only.sock",
                ManagedSocketType::Dgram,
                SocketMode::Mode0666,
                None,
                None,
                None,
                Some(true),
            ),
        ];

        // `gamma` tries to acquire `beta-only.sock` after `beta` failed on `shared.sock`.
        let mut s_gamma = mk_manifest("gamma", &[], &[]);
        s_gamma.managed_sockets = vec!["/run/down/beta-only.sock".into()];

        // 2) An earlier unit with MissingDependency claiming `dep-held.sock` prevents `zeta` from acquiring it!
        let mut s_missing_dep = mk_manifest("aa-missing-dep", &["nonexistent"], &[]);
        s_missing_dep.managed_sockets = vec!["/run/down/dep-held.sock".into()];

        let mut s_zeta = mk_manifest("zeta", &[], &[]);
        s_zeta.managed_sockets = vec!["/run/down/dep-held.sock".into()];

        // 3) InvalidManifest claiming `invalid-held.sock` blocks even alphabetically earlier `aa-claimant`!
        let mut s_aa_claimant = mk_manifest("aa-claimant", &[], &[]);
        s_aa_claimant.managed_sockets = vec!["/run/down/invalid-held.sock".into()];

        let invalid = vec![InvalidManifest {
            unit_id: Some("zz-broken".into()),
            path: PathBuf::from("/etc/down/services/zz-broken.service"),
            error: "bad param".into(),
            claimed_sockets: vec!["/run/down/invalid-held.sock".into()],
        }];

        let dag = DependencyGraph::build(
            &[
                s_zeta,
                s_beta,
                s_gamma,
                s_alpha,
                s_missing_dep,
                s_aa_claimant,
            ],
            &invalid,
        )
        .unwrap();

        assert_eq!(dag.launch_order(), &["alpha"]);
        let issue_of = |id: &str| {
            dag.rejected()
                .iter()
                .find(|r| r.unit_id == id)
                .map(|r| &r.issue)
        };
        assert!(matches!(
            issue_of("beta"),
            Some(NodeIssue::DuplicateManagedSocket(_))
        ));
        assert!(matches!(
            issue_of("gamma"),
            Some(NodeIssue::DuplicateManagedSocket(_))
        ));
        assert!(matches!(
            issue_of("aa-missing-dep"),
            Some(NodeIssue::MissingDependency(_))
        ));
        assert!(matches!(
            issue_of("zeta"),
            Some(NodeIssue::DuplicateManagedSocket(_))
        ));
        assert!(matches!(
            issue_of("aa-claimant"),
            Some(NodeIssue::DuplicateManagedSocket(_))
        ));

        // 4) Real manifest discovery + DAG build: broken parameter declaration in `down-logd.service`
        //    still prevents `aa-hijack.service` from silently acquiring `/run/down/log.sock`.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("down-graph-inv-{}-{nanos}", std::process::id()));
        let svcs = root.join("services");
        fs::create_dir_all(&svcs).unwrap();
        fs::set_permissions(&svcs, fs::Permissions::from_mode(0o755)).unwrap();
        let passwd = root.join("passwd");
        let group = root.join("group");
        fs::write(
            &passwd,
            "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n",
        )
        .unwrap();
        fs::write(&group, "root:x:0:\nnobody:x:65534:\nclients:x:200:\n").unwrap();
        let bin = root.join("bin");
        fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        for (name, body) in [
            (
                "zz-logd",
                format!(
                    "SERVICE_ID=zz-logd\nEXEC={}\nUSER=nobody\nREADINESS_MODE=notify\n\
                     MANAGED_SOCKET=/run/down/log.sock;type=stream;bind=manager;mode=0666\n",
                    bin.display()
                ),
            ),
            (
                "aa-hijack",
                format!(
                    "SERVICE_ID=aa-hijack\nEXEC={}\nUSER=nobody\nREADINESS_MODE=notify\n\
                     MANAGED_SOCKET=/run/down/log.sock;mode=0660;group=clients;bind=manager;type=dgram\n",
                    bin.display()
                ),
            ),
            (
                "bb-svc",
                format!(
                    "SERVICE_ID=bb-svc\nEXEC={}\nUSER=nobody\nREADINESS_MODE=notify\n\
                     MANAGED_SOCKET=/run/down/bb.sock;bind=manager;type=dgram;mode=0600\n",
                    bin.display()
                ),
            ),
        ] {
            let p = svcs.join(format!("{name}.service"));
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let report = discover_services(&svcs, &ManifestPolicy::for_tests(&passwd, &group)).unwrap();
        let dag2 = DependencyGraph::build(&report.valid, &report.invalid).unwrap();
        assert_eq!(dag2.launch_order(), &["bb-svc"]);
        assert!(dag2.rejected().iter().any(|r| {
            r.unit_id == "aa-hijack" && matches!(r.issue, NodeIssue::DuplicateManagedSocket(_))
        }));
        assert!(dag2.rejected().iter().any(|r| {
            r.unit_id == "zz-logd" && matches!(r.issue, NodeIssue::InvalidManifest(_))
        }));
        let _ = fs::remove_dir_all(&root);
    }
}
