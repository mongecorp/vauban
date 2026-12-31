# Security policy

Report a vulnerability privately, through
[GitHub's private reporting](https://github.com/mongecorp/vauban/security/advisories/new): the
**Security** tab, then **Report a vulnerability**. Never in a public issue, discussion or pull
request.

## Which versions get fixes

Until 1.0, the newest release only, candidates included: a release gets no more security updates once the next one
is out, so upgrade to get them. Help with using it is given in
[issues](https://github.com/mongecorp/vauban/issues), as far as time allows.

## What happens to your report

The maintainer answers within 14 days, and agrees with you on when to disclose. Vauban is before 1.0: a fix
lands on `main` and in the next release. Once it is out, a vulnerability that a stable release had is published as a
[GitHub security advisory](https://github.com/mongecorp/vauban/security/advisories), with the versions it
affects and what to do. One that only release candidates had is not: the next candidate's notes say to upgrade.

## A vulnerable component that doesn't affect Vauban

[vauban.openvex.json](./vauban.openvex.json) names each one Vauban ships, and says why it can't be exploited there, in
a form scanners read.

## What we think could go wrong

[SECURITY-ASSESSMENT.md](./SECURITY-ASSESSMENT.md) says who may attack Vauban and how, and what stops them.
