# Security assessment

What could go wrong with Vauban, what stops it, and what doesn't yet. It covers the code of this repository and the
install its chart makes, as of 1.0.0-rc.3. The maintainer reads it again before each final version, and whenever a
change adds a way in, a secret, or a file format strangers can send.

A weakness you find goes through [SECURITY.md](./SECURITY.md), never in an issue.

## What is worth protecting

- **What a repository serves.** Whoever changes an image or a package changes what runs on the machines that pull it.
- **The verdict.** A pull that should be refused and isn't makes Vauban worse than nothing.
- **Accounts, sessions and tokens**, which open the two above.
- **Private artefacts**, and what Vauban says of them.
- **The audit record**, which tells what happened.
- **Vauban being up**, since deployments wait on it.

## Who may attack, and from where

| Who | What they can already do |
| --- | --- |
| Anyone on the network | reach `serve`: sign-in, the API and the registry protocols, and pull what is open to anyone |
| Someone allowed to pull | hold a token, and read what they were given |
| Someone allowed to push | send any bytes, under any name and media type, and have `work` read them |
| An upstream, or whoever answers for it | choose what a remote repository receives, redirects and token addresses included |
| A web page a signed-in person visits | send requests from their browser |
| Someone who controls a dependency or a build step | put code in what Vauban ships |

The operator is trusted: whoever holds the cluster, the database or the store holds Vauban. So is the identity provider,
for the people it signs in.

## The ways in, and what guards each

### Signing in

- **Guessing a password.** Passwords are 15 characters at least and kept as Argon2id. Attempts are throttled by name and
  by address. An unknown name costs as much time as a known one, and a bounded number are checked at once.
- **Stealing a session.** Its cookie is `Secure`, `HttpOnly` and `SameSite=Lax`, and an API request that changes
  something is refused from another origin.
- **Stealing a token.** Only its hash is kept. It ends within 366 days, and the bearer it is exchanged for within five
  minutes. A right taken away stops counting within two seconds.
- **Abusing sign-in through a provider.** State, nonce and PKCE tie the answer to the browser that asked.

### Pushing

- **A page that runs in someone's browser.** Browsers are told to run nothing a repository holds, and not to guess a
  type.
- **An archive that never ends.** Reading stops at 8 GiB a layer, 16 GiB an image and a million entries. An RPM database
  answers no more than it holds.
- **A file that crashes a reader.** The readers are in Rust, and are fuzzed every night. An event that stops `work` ten
  times is set aside, so the others go on.
- **Something that passes for what it isn't.** Content is addressed by its digest. Signatures and provenance are
  verified against the identities the operator trusts.

### Fetching from upstream

- **Being sent to the internal network.** Redirects and token addresses are followed to public addresses only, except
  where the upstream is itself private or the operator named the host.
- **Losing a credential.** It goes to the host it was configured for, and never follows a redirect to another.

### Serving

- **A forbidden artefact that gets out.** Under enforcement, a pull waits for its verdict: refused when it breaks a
  rule, and answered 503, not served, when it can't be judged.
- **Reading what isn't yours.** One adapter takes every authorisation decision, and a test of the architecture fails if
  another place does.
- **Injection.** Queries are parameterised. The interface is an Angular application, which escapes what it shows.

### Running

- **Moving on from a pod.** Pods run without root, with a read-only file system, no capability and no Kubernetes token.
  Production images hold no shell.
- **Changing the past.** The role that writes the audit record can add to it and read it, not change or delete it.
- **Changing the schema.** Only the migration's role can.

### Building and releasing

- **A bad dependency.** Versions and checksums are locked, and a known vulnerability refuses the change:
  [What a scanner finds](./CONTRIBUTING.md#what-a-scanner-finds).
- **A forged release.** Images and chart are signed keyless by the `ci` workflow, with an SBOM and their provenance, and
  [verify offline](./deploy/chart/vauban/README.md#verifying-what-you-install).

## The most likely, and the worst

| What | Likely | Harm | Where it stands |
| --- | --- | --- | --- |
| A crafted file uses up what reads it | high: anyone who may push can try | `work` stops and verdicts wait | bounded, with the limit below |
| A flood of downloads or requests | high where anyone may pull | Vauban slows or stops | partly: see below |
| A stolen token with the right to push | medium | bad artefacts under a good name | short-lived, revocable and audited. Requiring a signature stops what the thief can't sign |
| A malicious dependency | medium | code in Vauban | locked, scanned and reviewed |
| A mistake in an authorisation | low | private artefacts read, or changed | one place decides, and it is tested |
| The maintainer's account taken over | low | anything, signed as genuine | two-factor authentication, and one person: see below |

## What isn't covered

- **Nothing limits how much one address downloads** without an account
  ([#1769](https://github.com/mongecorp/vauban/issues/1769)). Limit it at your proxy.
- **A very large package database can still stop `work`.** The largest one read, 512 MiB by default, equals the memory
  the chart gives `work`. Such an image is set aside after ten attempts. Give `work` more memory if you hold large
  images.
- **The chart brings no network policy.** Limit what each pod may reach with your own:
  [Outbound connections](https://monge.build/vauban/docs/operate/outbound-connections) lists what it needs.
- **One maintainer reviews their own changes.** The gates run on each, but no second person approves.
- **No outside audit** has been made.

## What this assessment found

Three weaknesses, fixed in 1.0.0-rc.3: a stored page that ran in a browser, an RPM database that exhausted `work`, and a
token address that led `serve` to an internal one.
