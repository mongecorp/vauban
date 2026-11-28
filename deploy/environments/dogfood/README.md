# dogfood

The install Vauban runs on itself: `vauban.monge.build`, reconciled by Argo CD from this
directory on `main`.

| Path | Argo CD application | What it runs |
| --- | --- | --- |
| `root.yaml` | `vauban-dogfood` | app of apps over `apps/` — applied once, by hand |
| `apps/vauban.yaml` | `vauban` | the chart from `oci://ghcr.io/mongecorp/charts`, newest version, with `values.yaml` |
| `apps/database.yaml` | `vauban-database` | `database/` — a CloudNativePG cluster, database and owner `vauban_migration` |
| `apps/object-storage.yaml` | `vauban-object-storage` | Garage, single node |
| `operators/cloudnative-pg.yaml` | `cloudnative-pg` | the CloudNativePG operator — only if the cluster lacks one |

Every push to `main` that passes `just ci` publishes the image `ghcr.io/mongecorp/vauban:sha-<commit>`
and the chart `0.1.0-main.<run>` (`just publish`). Argo CD picks up the newest chart within
its refresh interval; the `migrate` hook runs before `serve` rolls.

## Bootstrap, once

Needs Argo CD, ingress-nginx, cert-manager with the `letsencrypt-prod` ClusterIssuer, and a DNS
record for `vauban.monge.build` pointing at the ingress.

1. The operator, if absent: `kubectl apply -n argocd -f operators/cloudnative-pg.yaml`.

2. The secrets — never in Git:

   ```bash
   kubectl create namespace vauban
   kubectl -n vauban create secret generic garage-rpc --from-literal=rpcSecret="$(openssl rand -hex 32)"
   kubectl -n vauban create secret docker-registry ghcr-pull \
     --docker-server=ghcr.io --docker-username=<github-user> --docker-password=<token with read:packages>
   ```

   `ghcr-pull` is not needed if both GHCR packages, `vauban` and `charts/vauban`, are public.

3. Argo CD's access to this repository (a read-only deploy key) and to the chart registry:

   ```bash
   kubectl -n argocd create secret generic vauban-repo \
     --from-literal=type=git --from-literal=url=git@github.com:mongecorp/vauban.git \
     --from-file=sshPrivateKey=<deploy-key>
   kubectl -n argocd create secret generic vauban-charts \
     --from-literal=type=helm --from-literal=enableOCI=true --from-literal=name=vauban-charts \
     --from-literal=url=ghcr.io/mongecorp/charts \
     --from-literal=username=<github-user> --from-literal=password=<token with read:packages>
   kubectl -n argocd label secret vauban-repo vauban-charts argocd.argoproj.io/secret-type=repository
   ```

4. `kubectl apply -n argocd -f root.yaml`.

5. Once `garage-0` is running, the bucket and the key Vauban will use:

   ```bash
   garage() { kubectl -n vauban exec garage-0 -- /garage "$@"; }
   garage bucket create vauban
   garage key create vauban
   garage bucket allow --read --write --owner vauban --key vauban
   kubectl -n vauban create secret generic vauban-object-storage \
     --from-literal=access-key-id=<key id> --from-literal=secret-access-key=<secret key>
   ```

   Nothing reads `vauban-object-storage` yet: the change that gives `vauban-storage` its durable
   store wires it into the chart.

## Adding to it

- A value the chart already has: `values.yaml`.
- Something the chart cannot express yet: the chart, in the change that needs it — never a
  manifest here that bypasses it.
- The two other database roles, when `serve` first opens a connection: a `managed.roles` entry
  per role in `database/cluster.yaml`, each with a `passwordSecret` created like step 2.
