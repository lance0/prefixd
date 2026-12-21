//! Depending on Docker's image store, Image can name the signed index, the
//! platform manifest or its config. Never resolve a mutable version tag here.
use super::{
    Args, Report, authenticate,
    compose::Deployment,
    download, local,
    policy::{Image, valid_digest},
    release_http, version,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::Path;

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
    let index = blob(dir, registry.as_ref(), &image.index_digest).await?;
    let digest = select(&index, &image.index_digest, platform)?;
    let child = blob(dir, registry.as_ref(), &digest).await?;
    let manifest: Manifest = verified(&child, &digest)?;
    valid_digest(&manifest.config.digest).then_some(
        running == image.index_digest || running == digest || running == manifest.config.digest,
    )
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
        trust_home: args.trust_home.clone(),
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
