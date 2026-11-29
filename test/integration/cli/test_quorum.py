# Copyright 2025 The Sigstore Authors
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
Tests for `sigstore verify quorum`, using the repository's offline assets.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sigstore._internal.trust import CertificateAuthority
from sigstore.verify import Verifier

BUNDLE_IDENTITY = ("https://github.com/login/oauth", "a@tny.town")


@pytest.fixture
def quorum_verifier(asset) -> Verifier:
    """
    A verifier whose trusted root includes the timestamp authority that signed
    the `tsa/*` fixtures, so that those bundles verify offline.
    """
    verifier = Verifier.staging(offline=True)
    authority = CertificateAuthority.from_json(asset("tsa/ca.json").as_posix())
    verifier._trusted_root._inner.timestamp_authorities = [authority._inner]
    return verifier


@pytest.fixture
def patch_verifier(monkeypatch, quorum_verifier):
    """
    Make the CLI's verifier selection (`Verifier.staging`) return the
    timestamp-authority-aware verifier.
    """
    import sigstore._cli

    monkeypatch.setattr(
        sigstore._cli.Verifier,
        "staging",
        classmethod(lambda cls, *, offline=False: quorum_verifier),
    )
    return quorum_verifier


def _write_roles(tmp_path: Path, roles: dict) -> Path:
    path = tmp_path / "roles.json"
    path.write_text(json.dumps(roles))
    return path


def test_cli_success_single_role(capsys, sigstore, asset, tmp_path, patch_verifier):
    roles = _write_roles(tmp_path, {"build": [list(BUNDLE_IDENTITY)]})

    sigstore(
        "--staging",
        "verify",
        "quorum",
        str(asset("bundle.txt")),
        "--roles",
        str(roles),
        "--bundle",
        str(asset("bundle.txt.sigstore")),
        "--offline",
    )

    captures = capsys.readouterr()
    assert json.loads(captures.out) == {"build": list(BUNDLE_IDENTITY)}


def test_cli_success_two_roles(capsys, sigstore, asset, tmp_path, patch_verifier):
    roles = _write_roles(
        tmp_path,
        {
            "build": [list(BUNDLE_IDENTITY)],
            "review": [
                ["https://accounts.google.com", "alexis.challande@trailofbits.com"]
            ],
        },
    )

    sigstore(
        "--staging",
        "verify",
        "quorum",
        str(asset("bundle.txt")),
        "--roles",
        str(roles),
        "--bundle",
        str(asset("bundle.txt.sigstore")),
        "--bundle",
        str(asset("tsa/bundle.txt.sigstore")),
        "--offline",
    )

    captures = capsys.readouterr()
    result = json.loads(captures.out)
    assert result["build"] == list(BUNDLE_IDENTITY)
    assert result["review"] == [
        "https://accounts.google.com",
        "alexis.challande@trailofbits.com",
    ]


def test_cli_failure_exit_one(capsys, sigstore, asset, tmp_path, patch_verifier):
    # Two roles, but only one verified signer.
    roles = _write_roles(
        tmp_path,
        {
            "build": [list(BUNDLE_IDENTITY)],
            "review": [list(BUNDLE_IDENTITY)],
        },
    )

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
            "--offline",
        )
    assert exc.value.code == 1


def test_cli_invalid_policy_exit_two(capsys, sigstore, asset, tmp_path):
    roles = _write_roles(tmp_path, {"build": []})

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
            "--offline",
        )
    assert exc.value.code == 2


def test_cli_unparseable_policy_exit_two(capsys, sigstore, asset, tmp_path):
    roles = tmp_path / "roles.json"
    roles.write_text("not json")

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
            "--offline",
        )
    assert exc.value.code == 2


def test_cli_missing_input_exit_two(capsys, sigstore, asset, tmp_path):
    roles = _write_roles(tmp_path, {"build": [list(BUNDLE_IDENTITY)]})

    with pytest.raises(SystemExit) as exc:
        sigstore(
            "--staging",
            "verify",
            "quorum",
            str(tmp_path / "does-not-exist"),
            "--roles",
            str(roles),
            "--bundle",
            str(asset("bundle.txt.sigstore")),
            "--offline",
        )
    assert exc.value.code == 2


def test_cli_missing_roles_exit_two(capsys, sigstore, asset, tmp_path):
    with pytest.raises(SystemExit) as exc:
        sigstore(
            "--staging",
            "verify",
            "quorum",
            str(asset("bundle.txt")),
            "--roles",
            str(tmp_path / "missing.json"),
            "--bundle",
            str(asset("bundle.txt.sigstore")),
            "--offline",
        )
    assert exc.value.code == 2


def test_cli_missing_bundle_exit_two(capsys, sigstore, asset, tmp_path):
    roles = _write_roles(tmp_path, {"build": [list(BUNDLE_IDENTITY)]})

    with pytest.raises(SystemExit) as exc:
        sigstore(
            "--staging",
            "verify",
            "quorum",
            str(asset("bundle.txt")),
            "--roles",
            str(roles),
            "--bundle",
            str(tmp_path / "missing.bundle"),
            "--offline",
        )
    assert exc.value.code == 2


def test_cli_malformed_bundle_skipped(
    capsys, sigstore, asset, tmp_path, patch_verifier
):
    roles = _write_roles(tmp_path, {"build": [list(BUNDLE_IDENTITY)]})

    sigstore(
        "--staging",
        "verify",
        "quorum",
        str(asset("bundle.txt")),
        "--roles",
        str(roles),
        "--bundle",
        str(asset("bundle_invalid_version.txt.sigstore")),
        "--bundle",
        str(asset("bundle.txt.sigstore")),
        "--offline",
    )

    captures = capsys.readouterr()
    assert json.loads(captures.out) == {"build": list(BUNDLE_IDENTITY)}
