# Copyright 2026 The Sigstore Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Tests for `--trust-epochs` on the `sigstore verify` subcommands, using the
repository's offline assets.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sigstore.verify import Verifier

# The integrated time of `bundle.txt.sigstore`'s Rekor entry.
BUNDLE_TIME = 1682468469

BUNDLE_IDENTITY = ("https://github.com/login/oauth", "a@tny.town")


@pytest.fixture
def epochs_file(tmp_path) -> Path:
    """
    A trust epochs configuration file covering `bundle.txt.sigstore`.
    """
    verifier = Verifier.staging(offline=True)
    root = json.loads(verifier._trusted_root._inner.to_json())
    path = tmp_path / "epochs.json"
    path.write_text(
        json.dumps(
            [{"start": BUNDLE_TIME - 100, "end": BUNDLE_TIME + 100, "root": root}]
        )
    )
    return path


def _verify_identity_args(asset, epochs: Path) -> list[str]:
    return [
        "verify",
        "identity",
        str(asset("bundle.txt")),
        "--bundle",
        str(asset("bundle.txt.sigstore")),
        "--cert-identity",
        BUNDLE_IDENTITY[1],
        "--cert-oidc-issuer",
        BUNDLE_IDENTITY[0],
        "--trust-epochs",
        str(epochs),
    ]


def test_identity_success(capsys, sigstore, asset, epochs_file):
    sigstore(*_verify_identity_args(asset, epochs_file))

    captures = capsys.readouterr()
    assert captures.err.startswith("OK:")


def test_identity_verification_failure_exit_one(sigstore, asset, tmp_path):
    # The configuration is valid, but no epoch covers the bundle.
    verifier = Verifier.staging(offline=True)
    root = json.loads(verifier._trusted_root._inner.to_json())
    epochs = tmp_path / "epochs.json"
    epochs.write_text(json.dumps([{"start": 1, "end": 2, "root": root}]))

    with pytest.raises(SystemExit) as exc:
        sigstore(*_verify_identity_args(asset, epochs))
    assert exc.value.code == 1


def test_identity_unreadable_file_exit_two(sigstore, asset, tmp_path):
    with pytest.raises(SystemExit) as exc:
        sigstore(*_verify_identity_args(asset, tmp_path / "does-not-exist.json"))
    assert exc.value.code == 2


def test_identity_unparseable_file_exit_two(sigstore, asset, tmp_path):
    epochs = tmp_path / "epochs.json"
    epochs.write_text("not json")

    with pytest.raises(SystemExit) as exc:
        sigstore(*_verify_identity_args(asset, epochs))
    assert exc.value.code == 2


def test_identity_invalid_config_exit_two(sigstore, asset, tmp_path):
    # Overlapping intervals are rejected.
    verifier = Verifier.staging(offline=True)
    root = json.loads(verifier._trusted_root._inner.to_json())
    epochs = tmp_path / "epochs.json"
    epochs.write_text(
        json.dumps(
            [
                {"start": 0, "end": 100, "root": root},
                {"start": 50, "end": 150, "root": root},
            ]
        )
    )

    with pytest.raises(SystemExit) as exc:
        sigstore(*_verify_identity_args(asset, epochs))
    assert exc.value.code == 2


def test_identity_staging_conflict_exit_two(sigstore, asset, epochs_file):
    with pytest.raises(SystemExit) as exc:
        sigstore("--staging", *_verify_identity_args(asset, epochs_file))
    assert exc.value.code == 2


def test_identity_trust_config_conflict_exit_two(sigstore, asset, epochs_file):
    with pytest.raises(SystemExit) as exc:
        sigstore(
            "--trust-config",
            str(asset("trust_config/config.v1.json")),
            *_verify_identity_args(asset, epochs_file),
        )
    assert exc.value.code == 2


def test_identity_certificate_signature_conflict_exit_two(sigstore, asset, epochs_file):
    with pytest.raises(SystemExit) as exc:
        sigstore(
            "verify",
            "identity",
            str(asset("bundle.txt")),
            "--certificate",
            str(asset("bundle.txt.crt")),
            "--signature",
            str(asset("bundle.txt.sig")),
            "--cert-identity",
            BUNDLE_IDENTITY[1],
            "--cert-oidc-issuer",
            BUNDLE_IDENTITY[0],
            "--trust-epochs",
            str(epochs_file),
        )
    assert exc.value.code == 2


def test_github_verification_failure_exit_one(sigstore, asset, epochs_file):
    # The epoch covers the bundle, but its identity is not a GitHub
    # Actions identity, so the GitHub claims policy rejects it.
    with pytest.raises(SystemExit) as exc:
        sigstore(
            "verify",
            "github",
            str(asset("bundle.txt")),
            "--bundle",
            str(asset("bundle.txt.sigstore")),
            "--cert-identity",
            BUNDLE_IDENTITY[1],
            "--trust-epochs",
            str(epochs_file),
        )
    assert exc.value.code == 1


def test_github_certificate_signature_conflict_exit_two(sigstore, asset, epochs_file):
    with pytest.raises(SystemExit) as exc:
        sigstore(
            "verify",
            "github",
            str(asset("bundle.txt")),
            "--certificate",
            str(asset("bundle.txt.crt")),
            "--signature",
            str(asset("bundle.txt.sig")),
            "--cert-identity",
            BUNDLE_IDENTITY[1],
            "--trust-epochs",
            str(epochs_file),
        )
    assert exc.value.code == 2


def test_quorum_success(capsys, sigstore, asset, tmp_path, epochs_file):
    roles = tmp_path / "roles.json"
    roles.write_text(json.dumps({"build": [list(BUNDLE_IDENTITY)]}))

    sigstore(
        "verify",
        "quorum",
        str(asset("bundle.txt")),
        "--roles",
        str(roles),
        "--bundle",
        str(asset("bundle.txt.sigstore")),
        "--trust-epochs",
        str(epochs_file),
    )

    captures = capsys.readouterr()
    assert json.loads(captures.out) == {"build": list(BUNDLE_IDENTITY)}


def test_quorum_staging_conflict_exit_two(sigstore, asset, tmp_path, epochs_file):
    roles = tmp_path / "roles.json"
    roles.write_text(json.dumps({"build": [list(BUNDLE_IDENTITY)]}))

    with pytest.raises(SystemExit) as exc:
        sigstore(
            "--staging",
            "verify",
            "quorum",
            str(asset("bundle.txt")),
            "--roles",
            str(roles),
            "--bundle",
            str(asset("bundle.txt.sigstore")),
            "--trust-epochs",
            str(epochs_file),
        )
    assert exc.value.code == 2


def test_quorum_verification_failure_exit_one(sigstore, asset, tmp_path):
    # The configuration does not cover the bundle, so it cannot fill the
    # role.
    verifier = Verifier.staging(offline=True)
    root = json.loads(verifier._trusted_root._inner.to_json())
    epochs = tmp_path / "epochs.json"
    epochs.write_text(json.dumps([{"start": 1, "end": 2, "root": root}]))
    roles = tmp_path / "roles.json"
    roles.write_text(json.dumps({"build": [list(BUNDLE_IDENTITY)]}))

    with pytest.raises(SystemExit) as exc:
        sigstore(
            "verify",
            "quorum",
            str(asset("bundle.txt")),
            "--roles",
            str(roles),
            "--bundle",
            str(asset("bundle.txt.sigstore")),
            "--trust-epochs",
            str(epochs),
        )
    assert exc.value.code == 1
