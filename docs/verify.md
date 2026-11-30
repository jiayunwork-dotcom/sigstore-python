# Verifying

## Generic identities

This is the most common verification done with `sigstore`, and therefore
the one you probably want: you can use it to verify that a signature was
produced by a particular identity (like `hamilcar@example.com`), as attested
to by a particular OIDC provider (like `https://github.com/login/oauth`).

```console
$ sigstore verify identity --cert-identity <IDENTITY> --cert-oidc-issuer <URL> FILE_OR_DIGEST
```

The following command will verify that the bundle `tests/assets/bundle.txt.sigstore` was signed by `a@tny.town` using
the staging infrastructure of `sigstore`.

```console
$ sigstore --staging verify identity --cert-identity "a@tny.town" --cert-oidc-issuer "https://github.com/login/oauth" test/assets/bundle.txt
```

## Verifying from GitHub Actions

If your signatures are coming from GitHub Actions (e.g., a workflow that uses its [ambient credentials](./signing.md#signing-with-ambient-credentials)),
then you can use the `sigstore verify github` subcommand to verify
claims more precisely than `sigstore verify identity` allows.

`sigstore verify github` can be used to verify claims specific to signatures coming from GitHub
Actions. `sigstore-python` signs releases via GitHub Actions, so the examples below are working
examples of how you can verify a given `sigstore-python` release.

When using `sigstore verify github`, you must pass `--cert-identity` or `--repository`, or both.
Unlike `sigstore verify identity`, `--cert-oidc-issuer` is **not** required (since it's
inferred to be GitHub Actions).

Verifying with `--cert-identity`:

```console
$ sigstore verify github sigstore-0.10.0-py3-none-any.whl \
    --bundle sigstore-0.10.0-py3-none-any.whl.bundle \
    --cert-identity https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v0.10.0
```

Verifying with `--repository`:

```console
$ sigstore verify github sigstore-0.10.0-py3-none-any.whl \
    --bundle sigstore-0.10.0-py3-none-any.whl.bundle \
    --repository sigstore/sigstore-python
```

Additional GitHub Actions specific claims can be verified like so:

```console
$ sigstore verify github sigstore-0.10.0-py3-none-any.whl \
    --bundle sigstore-0.10.0-py3-none-any.whl.bundle \
    --cert-identity https://github.com/sigstore/sigstore-python/.github/workflows/release.yml@refs/tags/v0.10.0 \
    --trigger release \
    --sha 66581529803929c3ccc45334632ccd90f06e0de4 \
    --name Release \
    --repository sigstore/sigstore-python \
    --ref refs/tags/v0.10.0
```

## Verifying a quorum of signatures

`sigstore verify quorum` verifies that a set of *distinct* signers jointly
attest to a single artifact, one signer per named role. This is useful when,
for example, an artifact must be signed both by a build identity and by a
separate review identity, with different groups eligible for each.

The roles policy is a JSON object mapping each role name to a non-empty list of
candidate identities. Each candidate is an `[issuer, identity]` pair, where the
issuer is the certificate's OIDC issuer and the identity is a certificate SAN
(email, URI, or Sigstore "other name"), exactly as used by `sigstore verify
identity`:

```json
{
  "build": [
    ["https://token.actions.githubusercontent.com", "https://github.com/example/project/.github/workflows/build.yml@refs/heads/main"]
  ],
  "review": [
    ["https://accounts.google.com", "reviewer@example.com"],
    ["https://github.com/login/oauth", "another-reviewer@example.com"]
  ]
}
```

Every role must be assigned to exactly one verified signer, and each signer may
fill at most one role. Signers are distinguished by their `(issuer, SAN)` pair,
so the same identity (even with a rotated certificate) cannot occupy two roles.
Both artifact bundles and DSSE attestation bundles are accepted and may be
mixed. A complete assignment is required; the order of roles and bundles does
not matter.

```console
$ sigstore verify quorum foo.txt \
    --roles roles.json \
    --bundle foo.txt.build.sigstore.json \
    --bundle foo.txt.review.sigstore.json
```

`--bundle` may be repeated to supply any number of bundles. On success the
role-to-identity assignment is written to stdout as JSON and the command exits
with status `0`:

```json
{
  "build": ["https://token.actions.githubusercontent.com", "https://github.com/example/project/.github/workflows/build.yml@refs/heads/main"],
  "review": ["https://accounts.google.com", "reviewer@example.com"]
}
```

If the roles cannot all be filled, the command exits with status `1`. Invalid
arguments, an invalid roles policy, or a file that cannot be read cause an exit
status of `2`. Bundles that are malformed or fail verification are skipped.

## Verifying with trust epochs

Sigstore's root of trust rotates over time, and verifying an older artifact
may require the trusted root that was in effect when it was signed. The
`--trust-epochs FILE` option (available on `sigstore verify identity`,
`sigstore verify github`, and `sigstore verify quorum`) verifies against an
explicit sequence of *trust epochs* instead of the current production (or
staging) trust root.

The file contains a JSON list of epoch objects, each with exactly three
members:

* `start` and `end`: the epoch's half-open time interval, as UTC Unix
  timestamps in whole seconds (`start` inclusive, `end` exclusive);
* `root`: a Sigstore `TrustedRoot` JSON object that is authoritative for
  the interval.

Intervals may be unordered and may contain gaps, but must not overlap or be
empty:

```json
[
  {
    "start": 1682467200,
    "end": 1719792000,
    "root": { "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1", "...": "..." }
  },
  {
    "start": 1719792000,
    "end": 1751328000,
    "root": { "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1", "...": "..." }
  }
]
```

A bundle verifies only when exactly one epoch accepts it: the bundle's
certificate chain, SCT, Rekor entry, and signed timestamps must all verify
against that epoch's root, and every trusted time established under that
root (verified TSA timestamps, plus the Rekor integrated time when it is
bound by a verified inclusion promise) must fall within the epoch's
interval. A quorum may be satisfied by bundles accepted by different epochs
within the same configuration.

```console
$ sigstore verify identity foo.txt \
    --bundle foo.txt.sigstore.json \
    --cert-identity 'hamilcar@example.com' \
    --cert-oidc-issuer 'https://github.com/login/oauth' \
    --trust-epochs epochs.json
```

`--trust-epochs` only accepts complete bundles: it cannot be combined with
`--staging`, `--trust-config`, `--certificate`, or `--signature`, and doing
so (or supplying an unreadable or invalid file) causes an exit status of
`2`. Verification failures cause an exit status of `1`.

## Verifying against a bundle

By default, `sigstore verify identity` will attempt to find a `<filename>.sigstore.json`
or `<filename>.sigstore` in the same directory as the file being verified:

```console
# looks for foo.txt.sigstore.json
$ sigstore verify identity foo.txt \
    --cert-identity 'hamilcar@example.com' \
    --cert-oidc-issuer 'https://github.com/login/oauth'
```

Multiple files can be verified at once:

```console
# looks for {foo,bar}.txt.sigstore.json
$ python -m sigstore verify identity foo.txt bar.txt \
    --cert-identity 'hamilcar@example.com' \
    --cert-oidc-issuer 'https://github.com/login/oauth'
```

## Verifying a digest instead of a file

`sigstore-python` supports verifying digests directly, without requiring the artifact to be
present. The digest should be prefixed with the `sha256:` string:

```console
$ sigstore verify identity sha256:ce8ab2822671752e201ea1e19e8c85e73d497e1c315bfd9c25f380b7625d1691 \
    --cert-identity 'hamilcar@example.com' \
    --cert-oidc-issuer 'https://github.com/login/oauth'
    --bundle 'foo.txt.sigstore.json'
```