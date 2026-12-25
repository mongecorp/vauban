use std::io::ErrorKind;
use std::path::PathBuf;

use crate::application::{PullSecrets, PullSecretsUnavailable};
use crate::domain::SecretName;

/// The key a `kubernetes.io/dockerconfigjson` Secret holds its credentials under.
const CREDENTIALS: &str = ".dockerconfigjson";

/// Pull Secrets as Kubernetes mounts them: a folder for each, named as the Secret, in `folder`.
pub struct MountedPullSecrets {
    pub folder: PathBuf,
}

impl PullSecrets for MountedPullSecrets {
    async fn read(&self, secret: &SecretName) -> Result<Option<String>, PullSecretsUnavailable> {
        let file = self.folder.join(secret.to_string()).join(CREDENTIALS);
        match tokio::fs::read_to_string(file).await {
            Ok(text) => Ok((!text.trim().is_empty()).then_some(text)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(PullSecretsUnavailable {
                secret: secret.clone(),
                why: error.to_string(),
            }),
        }
    }
}
