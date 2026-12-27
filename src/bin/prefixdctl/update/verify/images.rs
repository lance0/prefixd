//! Depending on Docker's image store, Image can name the signed index, the
//! platform manifest or its config. Never resolve a mutable version tag here.
use super::{
    Args, Report, authenticate, capture,
    compose::Deployment,
    download, local,
    policy::{Image, valid_digest},
    release_http, version,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Deserialize)]
struct Index {
    manifests: Vec<Child>,
}
#[derive(Deserialize)]
struct Child {
    digest: String,
    platform: Platform,
}
#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
    variant: Option<String>,
}
#[derive(Deserialize)]
struct Manifest {
    config: Config,
}
#[derive(Deserialize)]
struct Config {
    digest: String,
}

fn verified<T: serde::de::DeserializeOwned>(bytes: &[u8], digest: &str) -> Option<T> {
    let mut expected = [0; 32];
    hex::decode_to_slice(digest.strip_prefix("sha256:")?, &mut expected).ok()?;
    if Sha256::digest(bytes).as_slice() != expected {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn select(bytes: &[u8], digest: &str, platform: &str) -> Option<String> {
    let index: Index = verified(bytes, digest)?;
    let arch = platform.strip_prefix("linux/")?;
    let mut children = index.manifests.into_iter().filter(|entry| {
        let p = &entry.platform;
        p.os == "linux"
            && p.architecture == arch
            && (p.variant.is_none() || (arch == "arm64" && p.variant.as_deref() == Some("v8")))
    });
    let child = children.next()?;
    (children.next().is_none() && valid_digest(&child.digest)).then_some(child.digest)
}

struct Registry {
    http: reqwest::Client,
    token: String,
    repository: String,
}

impl Registry {
    async fn public(image: &Image) -> Option<Self> {
        #[derive(Deserialize)]
        struct Token {
            token: String,
        }
        let repository = image.repository.strip_prefix("ghcr.io/")?.to_owned();
        let http = release_http().ok()?;
        let url =
            format!("https://ghcr.io/token?service=ghcr.io&scope=repository:{repository}:pull");
        let token: Token = serde_json::from_slice(&download(http.get(url)).await.ok()?).ok()?;
        Some(Self {
            http,
            token: token.token,
            repository,
        })
    }
}

async fn blob(dir: Option<&Path>, registry: Option<&Registry>, digest: &str) -> Option<Vec<u8>> {
    if let Some(dir) = dir {
        return local(
            &dir.join("blobs/sha256")
                .join(digest.strip_prefix("sha256:")?),
        );
    }
    let registry = registry?;
    let url = format!(
        "https://ghcr.io/v2/{}/manifests/{digest}",
        registry.repository
    );
    let request = registry.http.get(url).bearer_auth(&registry.token).header(reqwest::header::ACCEPT,
        "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json");
    download(request).await.ok()
}

// Image config metadata only. The config blob is not a layer, and every
// byte is checked against the digest named by the signed platform manifest.
async fn config_blob(
    dir: Option<&Path>,
    registry: Option<&Registry>,
    digest: &str,
) -> Option<Vec<u8>> {
    if let Some(dir) = dir {
        return local(
            &dir.join("blobs/sha256")
                .join(digest.strip_prefix("sha256:")?),
        );
    }
    let registry = registry?;
    let url = format!("https://ghcr.io/v2/{}/blobs/{digest}", registry.repository);
    let request = registry.http.get(url).bearer_auth(&registry.token).header(
        reqwest::header::ACCEPT,
        "application/vnd.oci.image.config.v1+json, application/vnd.docker.container.image.v1+json",
    );
    download(request).await.ok()
}

async fn links(
    image: &Image,
    platform: &str,
    dir: Option<&Path>,
    registry: Option<&Registry>,
) -> Option<(String, String)> {
    let index = blob(dir, registry, &image.index_digest).await?;
    let digest = select(&index, &image.index_digest, platform)?;
    let child = blob(dir, registry, &digest).await?;
    let manifest: Manifest = verified(&child, &digest)?;
    valid_digest(&manifest.config.digest).then_some((digest, manifest.config.digest))
}

async fn matches_image(
    image: &Image,
    platform: &str,
    dir: Option<&Path>,
    running: &str,
) -> Option<bool> {
    let registry = if dir.is_some() {
        None
    } else {
        Some(Registry::public(image).await?)
    };
    let (digest, config) = links(image, platform, dir, registry.as_ref()).await?;
    Some(running == image.index_digest || running == digest || running == config)
}

#[derive(Deserialize)]
struct ImageConfig {
    config: ContainerConfig,
}

#[derive(Deserialize)]
struct ContainerConfig {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "Volumes", default)]
    volumes: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "User", default)]
    user: Option<String>,
}

// Only equality matters. Do not keep a Debug shape that could print Env
// values, and normalize the order and empty spellings that Docker uses for
// the same container settings.
#[cfg_attr(test, derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
struct Metadata {
    env: Vec<String>,
    volumes: Vec<String>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    user: Option<String>,
}

impl Metadata {
    fn from_config(config: ContainerConfig) -> Self {
        let mut env = config.env.unwrap_or_default();
        env.sort();
        let volumes: BTreeSet<String> = config.volumes.unwrap_or_default().into_keys().collect();
        Self {
            env,
            volumes: volumes.into_iter().collect(),
            entrypoint: config.entrypoint.filter(|items| !items.is_empty()),
            cmd: config.cmd.filter(|items| !items.is_empty()),
            user: config.user.filter(|user| !user.is_empty()),
        }
    }
}

fn parse_docker_config(bytes: &[u8]) -> Option<Metadata> {
    serde_json::from_slice::<ContainerConfig>(bytes)
        .ok()
        .map(Metadata::from_config)
}

async fn local_metadata(reference: &str) -> Option<Metadata> {
    let mut cmd = super::compose::docker();
    cmd.args([
        "image",
        "inspect",
        "--format",
        "{{json .Config}}",
        reference,
    ]);
    let output = capture(cmd).await.ok()?;
    parse_docker_config(&output)
}

async fn registry_metadata(image: &Image, platform: &str) -> Option<Metadata> {
    let registry = Registry::public(image).await?;
    let (_, config) = links(image, platform, None, Some(&registry)).await?;
    let bytes = config_blob(None, Some(&registry), &config).await?;
    let doc: ImageConfig = verified(&bytes, &config)?;
    Some(Metadata::from_config(doc.config))
}

async fn image_metadata(image: &Image, platform: &str) -> Option<Metadata> {
    let reference = format!("{}@{}", image.repository, image.index_digest);
    if let Some(metadata) = local_metadata(&reference).await {
        return Some(metadata);
    }
    registry_metadata(image, platform).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Controller,
    Dashboard,
}

#[derive(Clone, Copy)]
enum Field {
    Environment,
    Volumes,
    Entrypoint,
    Command,
    User,
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Refuse(&'static str),
    Unknown(&'static str),
}

fn source_mismatch(role: Role) -> &'static str {
    match role {
        Role::Controller => {
            "The running controller image does not match the signed old release; keep the running version or use the manual upgrade guide."
        }
        Role::Dashboard => {
            "The running dashboard image does not match the signed old release; keep the running version or use the manual upgrade guide."
        }
    }
}

fn source_unavailable(role: Role) -> &'static str {
    match role {
        Role::Controller => {
            "The running controller image is not verified because the signed old release image could not be read; retry while connected or use the manual upgrade guide."
        }
        Role::Dashboard => {
            "The running dashboard image is not verified because the signed old release image could not be read; retry while connected or use the manual upgrade guide."
        }
    }
}

fn old_unavailable(role: Role) -> &'static str {
    match role {
        Role::Controller => {
            "The old controller image metadata is not verified because it could not be read; retry while connected or use the manual upgrade guide."
        }
        Role::Dashboard => {
            "The old dashboard image metadata is not verified because it could not be read; retry while connected or use the manual upgrade guide."
        }
    }
}

fn new_unavailable(role: Role) -> &'static str {
    match role {
        Role::Controller => {
            "The new controller image metadata is not verified because it could not be read; retry while connected or use the manual upgrade guide."
        }
        Role::Dashboard => {
            "The new dashboard image metadata is not verified because it could not be read; retry while connected or use the manual upgrade guide."
        }
    }
}

fn difference(role: Role, field: Field) -> &'static str {
    match (role, field) {
        (Role::Controller, Field::Environment) => {
            "The controller image environment differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Controller, Field::Volumes) => {
            "The controller image volumes differ between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Controller, Field::Entrypoint) => {
            "The controller image entrypoint differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Controller, Field::Command) => {
            "The controller image command differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Controller, Field::User) => {
            "The controller image user differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Dashboard, Field::Environment) => {
            "The dashboard image environment differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Dashboard, Field::Volumes) => {
            "The dashboard image volumes differ between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Dashboard, Field::Entrypoint) => {
            "The dashboard image entrypoint differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Dashboard, Field::Command) => {
            "The dashboard image command differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
        (Role::Dashboard, Field::User) => {
            "The dashboard image user differs between the old and new releases; keep the old version or use the manual upgrade guide."
        }
    }
}

fn compatible_environment(role: Role, old: &[String], new: &[String]) -> bool {
    const DNS: &str = "BUN_CONFIG_DNS_TIME_TO_LIVE_SECONDS=";
    old == new
        || (role == Role::Dashboard
            && new.len() == old.len() + 1
            && !old.iter().any(|v| v.starts_with(DNS))
            && new
                .iter()
                .filter(|v| *v != "BUN_CONFIG_DNS_TIME_TO_LIVE_SECONDS=0")
                .eq(old))
}

fn judge(
    role: Role,
    running: Option<bool>,
    old: Option<&Metadata>,
    new: Option<&Metadata>,
) -> Vec<Verdict> {
    let mut verdicts = Vec::new();
    match running {
        Some(true) => {}
        Some(false) => verdicts.push(Verdict::Refuse(source_mismatch(role))),
        None => verdicts.push(Verdict::Unknown(source_unavailable(role))),
    }
    let old = match old {
        Some(metadata) => Some(metadata),
        None => {
            verdicts.push(Verdict::Unknown(old_unavailable(role)));
            None
        }
    };
    let new = match new {
        Some(metadata) => Some(metadata),
        None => {
            verdicts.push(Verdict::Unknown(new_unavailable(role)));
            None
        }
    };
    if let (Some(old), Some(new)) = (old, new) {
        for (field, changed) in [
            (
                Field::Environment,
                !compatible_environment(role, &old.env, &new.env),
            ),
            (Field::Volumes, old.volumes != new.volumes),
            (Field::Entrypoint, old.entrypoint != new.entrypoint),
            (Field::Command, old.cmd != new.cmd),
            (Field::User, old.user != new.user),
        ] {
            if changed {
                verdicts.push(Verdict::Refuse(difference(role, field)));
            }
        }
    }
    verdicts
}

fn record(plan: &mut super::plan::Plan, verdicts: Vec<Verdict>) {
    for verdict in verdicts {
        match verdict {
            Verdict::Refuse(reason) => plan.refuse(reason),
            Verdict::Unknown(reason) => plan.unknown(reason),
        }
    }
}

pub(super) async fn preview(
    deployment: &Deployment,
    source: &super::policy::Manifest,
    target: &super::policy::Manifest,
    plan: &mut super::plan::Plan,
) {
    let mut verified = true;
    for (role, running, old_image, new_image) in [
        (
            Role::Controller,
            deployment.controller.as_str(),
            &source.images.controller,
            &target.images.controller,
        ),
        (
            Role::Dashboard,
            deployment.dashboard.as_str(),
            &source.images.dashboard,
            &target.images.dashboard,
        ),
    ] {
        let source = async {
            let reference = format!("{}@{}", old_image.repository, old_image.index_digest);
            let mut inspect = super::compose::docker();
            inspect.args(["image", "inspect", "--format", "{{.Id}}", &reference]);
            if let Ok(id) = capture(inspect).await
                && std::str::from_utf8(&id).is_ok_and(|s| s.trim() == running)
            {
                return Some(true);
            }
            matches_image(old_image, &deployment.platform, None, running).await
        };
        let (matched, old, new) = tokio::join!(
            source,
            image_metadata(old_image, &deployment.platform),
            image_metadata(new_image, &deployment.platform)
        );
        let verdicts = judge(role, matched, old.as_ref(), new.as_ref());
        verified &= verdicts.is_empty();
        record(plan, verdicts);
    }
    plan.images_verified = verified;
}

pub(super) async fn source(args: &Args, deployment: &Deployment) -> &'static str {
    if version(&args.from_version) < Some([0, 30, 0]) {
        return "unverified source: release predates signed manifests";
    }
    let tag = format!("v{}", args.from_version);
    let dir = args.bundle_dir.as_ref().map(|d| d.join(&tag));
    let source_args = Args {
        to: tag.clone(),
        from_version: args.from_version.clone(),
        bundle_dir: dir.clone(),
        trusted_root: args.trusted_root.clone(),
        tags: args.tags.clone(),
        trust: args.trust.clone(),
    };
    let Ok(source) = authenticate(&source_args, &tag, &mut Report::new()).await else {
        return "unknown: cannot verify signed source release";
    };
    let (controller, dashboard) = tokio::join!(
        matches_image(
            &source.images.controller,
            &deployment.platform,
            dir.as_deref(),
            &deployment.controller
        ),
        matches_image(
            &source.images.dashboard,
            &deployment.platform,
            dir.as_deref(),
            &deployment.dashboard
        )
    );
    match (controller, dashboard) {
        (Some(false), _) | (_, Some(false)) => {
            "drift: running image ID differs from signed source image"
        }
        (Some(true), Some(true)) => "both running image IDs match signed source images",
        _ => "unknown: source index or platform manifest unavailable or invalid",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base() -> Metadata {
        Metadata {
            env: vec!["PATH=/usr/bin".into(), "PREFIXD_MODE=controller".into()],
            volumes: vec!["/data".into()],
            entrypoint: Some(vec!["/usr/local/bin/prefixd".into()]),
            cmd: Some(vec!["serve".into()]),
            user: Some("1000:1000".into()),
        }
    }

    #[test]
    fn only_dashboard_may_add_zero_dns_ttl() {
        let old = base().env;
        let mut new = old.clone();
        new.insert(0, "BUN_CONFIG_DNS_TIME_TO_LIVE_SECONDS=0".into());
        assert!(compatible_environment(Role::Dashboard, &old, &new));
        assert!(!compatible_environment(Role::Controller, &old, &new));
        let mut changed = new.clone();
        changed[0].push('1');
        assert!(!compatible_environment(Role::Dashboard, &old, &changed));
        assert!(!compatible_environment(Role::Dashboard, &changed, &new));
        new.insert(0, new[0].clone());
        assert!(!compatible_environment(Role::Dashboard, &changed, &new));
    }

    #[test]
    fn every_metadata_field_refuses_for_both_images() {
        type Mutation = (&'static str, Field, fn(&mut Metadata));
        let cases: [Mutation; 5] = [
            ("environment", Field::Environment, |m| {
                m.env.push("EXTRA=secret-that-must-not-print".into())
            }),
            ("volumes", Field::Volumes, |m| {
                m.volumes.push("/extra".into())
            }),
            ("entrypoint", Field::Entrypoint, |m| {
                m.entrypoint = Some(vec!["/bin/other".into()])
            }),
            ("command", Field::Command, |m| {
                m.cmd = Some(vec!["other".into()])
            }),
            ("user", Field::User, |m| m.user = Some("0:0".into())),
        ];
        for role in [Role::Controller, Role::Dashboard] {
            let old = base();
            let same = judge(role, Some(true), Some(&old), Some(&old));
            assert!(same.is_empty());
            for (word, field, mutate) in cases {
                let mut new = base();
                mutate(&mut new);
                let verdicts = judge(role, Some(true), Some(&old), Some(&new));
                assert_eq!(verdicts, vec![Verdict::Refuse(difference(role, field))]);
                let reason = match &verdicts[0] {
                    Verdict::Refuse(reason) => *reason,
                    _ => unreachable!(),
                };
                let role_word = match role {
                    Role::Controller => "controller",
                    Role::Dashboard => "dashboard",
                };
                assert!(reason.contains(role_word), "{reason}");
                assert!(reason.contains(word), "{reason}");
                assert!(reason.contains("guide"), "{reason}");
                assert!(!reason.contains("secret-that-must-not-print"));
                assert!(!reason.contains("/extra"));
            }
        }
    }

    #[test]
    fn all_changed_fields_are_refused_together() {
        let old = base();
        let new = Metadata {
            env: Vec::new(),
            volumes: Vec::new(),
            entrypoint: None,
            cmd: Some(vec!["other".into()]),
            user: None,
        };
        for role in [Role::Controller, Role::Dashboard] {
            assert_eq!(
                judge(role, Some(true), Some(&old), Some(&new)),
                vec![
                    Verdict::Refuse(difference(role, Field::Environment)),
                    Verdict::Refuse(difference(role, Field::Volumes)),
                    Verdict::Refuse(difference(role, Field::Entrypoint)),
                    Verdict::Refuse(difference(role, Field::Command)),
                    Verdict::Refuse(difference(role, Field::User)),
                ]
            );
        }
    }

    #[test]
    fn unavailable_images_are_unknown_for_both_images() {
        let metadata = base();
        for role in [Role::Controller, Role::Dashboard] {
            assert_eq!(
                judge(role, None, Some(&metadata), Some(&metadata)),
                vec![Verdict::Unknown(source_unavailable(role))]
            );
            assert_eq!(
                judge(role, Some(false), Some(&metadata), Some(&metadata)),
                vec![Verdict::Refuse(source_mismatch(role))]
            );
            assert_eq!(
                judge(role, Some(true), None, Some(&metadata)),
                vec![Verdict::Unknown(old_unavailable(role))]
            );
            assert_eq!(
                judge(role, Some(true), Some(&metadata), None),
                vec![Verdict::Unknown(new_unavailable(role))]
            );
            assert_eq!(
                judge(role, Some(true), None, None),
                vec![
                    Verdict::Unknown(old_unavailable(role)),
                    Verdict::Unknown(new_unavailable(role))
                ]
            );
            for reason in [
                source_unavailable(role),
                source_mismatch(role),
                old_unavailable(role),
                new_unavailable(role),
            ] {
                assert!(reason.contains("guide"), "{reason}");
            }
        }
    }

    #[test]
    fn verdicts_accumulate_into_plan_refusals_and_unverified_reasons() {
        use super::super::plan::Plan;

        let mut plan = Plan::default();
        let old = base();
        let mut new = base();
        new.user = Some("0:0".into());
        record(
            &mut plan,
            judge(Role::Controller, Some(false), Some(&old), Some(&new)),
        );
        record(
            &mut plan,
            judge(Role::Dashboard, Some(true), None, Some(&old)),
        );
        assert_eq!(
            plan.refusals,
            vec![
                source_mismatch(Role::Controller),
                difference(Role::Controller, Field::User)
            ]
        );
        assert_eq!(plan.unverified, vec![old_unavailable(Role::Dashboard)]);
    }

    #[test]
    fn metadata_parsing_normalizes_docker_spelling_and_refuses_bad_shapes() {
        let config = json!({
            "User": "1000:1000",
            "Env": ["B=2", "A=1"],
            "Volumes": {"/data": {}},
            "Entrypoint": ["/entry"],
            "Cmd": ["serve"]
        });
        let parsed = parse_docker_config(&serde_json::to_vec(&config).unwrap()).unwrap();
        assert_eq!(
            parsed,
            Metadata {
                env: vec!["A=1".into(), "B=2".into()],
                volumes: vec!["/data".into()],
                entrypoint: Some(vec!["/entry".into()]),
                cmd: Some(vec!["serve".into()]),
                user: Some("1000:1000".into()),
            }
        );
        let equivalent = parse_docker_config(
            &serde_json::to_vec(&json!({
                "User": "",
                "Env": ["A=1", "B=2"],
                "Volumes": null,
                "Entrypoint": [],
                "Cmd": null
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            equivalent,
            Metadata {
                env: vec!["A=1".into(), "B=2".into()],
                volumes: Vec::new(),
                entrypoint: None,
                cmd: None,
                user: None,
            }
        );
        for bad in [
            b"".as_slice(),
            b"null",
            br#"{"Env":"A=1"}"#,
            br#"{"Env":[1]}"#,
            br#"{"Volumes":[]}"#,
            br#"{"User":[]}"#,
        ] {
            assert!(parse_docker_config(bad).is_none());
        }
        assert!(
            serde_json::from_slice::<ImageConfig>(b"{}").is_err(),
            "OCI config without config object is unavailable"
        );
        assert!(
            serde_json::from_slice::<ImageConfig>(br#"{"config":{"User":5}}"#).is_err(),
            "wrong user shape is unavailable"
        );
    }

    #[tokio::test]
    async fn config_blob_reads_only_the_verified_oci_config() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        let bytes = serde_json::to_vec(&json!({
            "config": {
                "Env": ["A=1"],
                "Volumes": {"/data": {}},
                "Entrypoint": ["/entry"],
                "Cmd": ["serve"],
                "User": "1000"
            }
        }))
        .unwrap();
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        std::fs::write(blobs.join(&digest[7..]), &bytes).unwrap();
        let read = config_blob(Some(dir.path()), None, &digest).await.unwrap();
        let doc: ImageConfig = verified(&read, &digest).unwrap();
        assert_eq!(
            Metadata::from_config(doc.config),
            Metadata {
                env: vec!["A=1".into()],
                volumes: vec!["/data".into()],
                entrypoint: Some(vec!["/entry".into()]),
                cmd: Some(vec!["serve".into()]),
                user: Some("1000".into()),
            }
        );
        let wrong = format!("sha256:{}", "0".repeat(64));
        assert!(verified::<ImageConfig>(&read, &wrong).is_none());
    }

    #[tokio::test]
    async fn follows_both_digest_links_for_the_selected_architecture() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        let put = |value: serde_json::Value| {
            let bytes = serde_json::to_vec(&value).unwrap();
            let hash = hex::encode(Sha256::digest(&bytes));
            std::fs::write(blobs.join(&hash), bytes).unwrap();
            format!("sha256:{hash}")
        };
        let config = format!("sha256:{}", "1".repeat(64));
        let child = put(json!({"config":{"digest":config}}));
        let entry =
            json!({"digest":child,"platform":{"os":"linux","architecture":"arm64","variant":"v8"}});
        let index = put(json!({"manifests":[entry]}));
        let image = Image {
            repository: "ghcr.io/lance0/prefixd".into(),
            index_digest: index.clone(),
        };
        let root = Some(dir.path());
        for id in [&index, &child, &config] {
            assert_eq!(
                matches_image(&image, "linux/arm64", root, id).await,
                Some(true)
            );
        }
        let unrelated = format!("sha256:{}", "2".repeat(64));
        assert_eq!(
            matches_image(&image, "linux/arm64", root, &unrelated).await,
            Some(false)
        );
        assert_eq!(
            matches_image(&image, "linux/amd64", root, &index).await,
            None
        );
        let duplicate = put(json!({"manifests":[entry,entry]}));
        assert_eq!(
            matches_image(
                &Image {
                    index_digest: duplicate,
                    repository: image.repository.clone()
                },
                "linux/arm64",
                root,
                &config
            )
            .await,
            None
        );
        for digest in [child, index] {
            let path = blobs.join(&digest[7..]);
            let mut data = std::fs::read(&path).unwrap();
            data.push(b' ');
            std::fs::write(&path, &data).unwrap();
            assert_eq!(
                matches_image(&image, "linux/arm64", root, &image.index_digest).await,
                None
            );
            data.pop();
            std::fs::write(path, data).unwrap();
        }
    }
}
