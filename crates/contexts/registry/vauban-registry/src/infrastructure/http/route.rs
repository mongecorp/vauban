//! Which endpoint a `/v2/` path names: a repository name may itself contain slashes.

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Endpoint<'a> {
    Uploads { name: &'a str },
    Upload { name: &'a str, upload: &'a str },
    Blob { name: &'a str, digest: &'a str },
    Manifest { name: &'a str, reference: &'a str },
    Tags { name: &'a str },
    Referrers { name: &'a str, subject: &'a str },
}

/// The endpoint for the path after `/v2/`, read from its end.
pub(super) fn endpoint(path: &str) -> Option<Endpoint<'_>> {
    if let Some(name) = path.strip_suffix("/tags/list") {
        return Some(Endpoint::Tags { name });
    }
    if let Some((name, subject)) = path.rsplit_once("/referrers/") {
        return is_segment(subject).then_some(Endpoint::Referrers { name, subject });
    }
    if let Some((name, upload)) = path.rsplit_once("/blobs/uploads/") {
        return match upload {
            "" => Some(Endpoint::Uploads { name }),
            upload => is_segment(upload).then_some(Endpoint::Upload { name, upload }),
        };
    }
    if let Some((name, reference)) = path.rsplit_once("/manifests/") {
        return is_segment(reference).then_some(Endpoint::Manifest { name, reference });
    }
    let (name, digest) = path.rsplit_once("/blobs/")?;
    is_segment(digest).then_some(Endpoint::Blob { name, digest })
}

fn is_segment(text: &str) -> bool {
    !text.is_empty() && !text.contains('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_nested_repository_name_before_the_uploads() {
        assert_eq!(
            endpoint("library/team/app/blobs/uploads/"),
            Some(Endpoint::Uploads {
                name: "library/team/app"
            })
        );
    }

    #[test]
    fn reads_an_upload_in_progress() {
        assert_eq!(
            endpoint("app/blobs/uploads/0193"),
            Some(Endpoint::Upload {
                name: "app",
                upload: "0193"
            })
        );
    }

    #[test]
    fn reads_a_blob_by_digest() {
        assert_eq!(
            endpoint("app/blobs/sha256:ab"),
            Some(Endpoint::Blob {
                name: "app",
                digest: "sha256:ab"
            })
        );
    }

    #[test]
    fn reads_a_manifest_by_tag_or_digest() {
        assert_eq!(
            endpoint("app/manifests/latest"),
            Some(Endpoint::Manifest {
                name: "app",
                reference: "latest"
            })
        );
    }

    #[test]
    fn a_repository_may_be_named_like_an_endpoint() {
        assert_eq!(
            endpoint("blobs/manifests/v1"),
            Some(Endpoint::Manifest {
                name: "blobs",
                reference: "v1"
            })
        );
    }

    #[test]
    fn reads_a_tag_list() {
        assert_eq!(
            endpoint("library/app/tags/list"),
            Some(Endpoint::Tags {
                name: "library/app"
            })
        );
    }

    #[test]
    fn reads_the_referrers_of_a_subject() {
        assert_eq!(
            endpoint("library/app/referrers/sha256:ab"),
            Some(Endpoint::Referrers {
                name: "library/app",
                subject: "sha256:ab"
            })
        );
    }

    #[test]
    fn names_no_endpoint_for_anything_else() {
        assert_eq!(endpoint("app/elsewhere"), None);
        assert_eq!(endpoint("app/blobs/"), None);
    }
}
