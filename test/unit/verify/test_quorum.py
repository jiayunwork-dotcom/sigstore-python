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
Tests for quorum verification (`Verifier.verify_quorum`).
"""

from __future__ import annotations

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import (
    ObjectIdentifier,
    OtherName,
    RFC822Name,
    SubjectAlternativeName,
    UniformResourceIdentifier,
)
from cryptography.x509.oid import NameOID

from sigstore._internal.trust import CertificateAuthority
from sigstore.errors import VerificationError
from sigstore.models import Bundle
from sigstore.verify import Verifier
from sigstore.verify.verifier import (
    MAX_QUORUM_ROLES,
    _assign_quorum_roles,
    _validate_quorum_roles,
)

# OIDC issuer extension OID (v1) as used by `policy.OIDCIssuer`.
_OIDC_ISSUER_OID = ObjectIdentifier("1.3.6.1.4.1.57264.1.1")


def _make_cert(
    *,
    issuer: str | None,
    sans: list[x509.GeneralName],
) -> x509.Certificate:
    """
    Build a self-signed certificate carrying the given OIDC issuer extension
    and SANs, for exercising the identity-extraction helpers.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])

    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_fixed_time())
        .not_valid_after(_fixed_time() + _one_day())
        .add_extension(SubjectAlternativeName(sans), critical=False)
    )
    if issuer is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(_OIDC_ISSUER_OID, issuer.encode()),
            critical=False,
        )

    return builder.sign(key, hashes.SHA256())


def _fixed_time():
    import datetime

    return datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)


def _one_day():
    import datetime

    return datetime.timedelta(days=1)


class TestValidateQuorumRoles:
    def test_valid(self):
        roles = {
            "build": [["https://issuer", "build@example.com"]],
            "review": [
                ["https://issuer", "review@example.com"],
                ["https://other", "alt@example.com"],
            ],
        }
        assert _validate_quorum_roles(roles) == {
            "build": [("https://issuer", "build@example.com")],
            "review": [
                ("https://issuer", "review@example.com"),
                ("https://other", "alt@example.com"),
            ],
        }

    @pytest.mark.parametrize(
        "roles",
        [
            pytest.param({}, id="empty"),
            pytest.param({"r": []}, id="empty-list"),
            pytest.param({"": [["i", "x"]]}, id="empty-name"),
            pytest.param({"r": [["i"]]}, id="short-pair"),
            pytest.param({"r": [["i", "x", "y"]]}, id="long-pair"),
            pytest.param({"r": [["", "x"]]}, id="empty-issuer"),
            pytest.param({"r": [["i", ""]]}, id="empty-identity"),
            pytest.param({"r": [[1, "x"]]}, id="non-string-issuer"),
            pytest.param({"r": [["i", 2]]}, id="non-string-identity"),
            pytest.param({"r": "notalist"}, id="not-a-list"),
            pytest.param({"r": ["notapair"]}, id="candidate-not-list"),
            pytest.param({1: [["i", "x"]]}, id="non-string-role-name"),
        ],
    )
    def test_invalid(self, roles):
        with pytest.raises(ValueError):
            _validate_quorum_roles(roles)

    def test_mapping_with_non_string_name(self):
        with pytest.raises(ValueError):
            _validate_quorum_roles({1: [["i", "x"]]})

    def test_too_many_roles(self):
        roles = {f"r{i}": [["i", f"x{i}"]] for i in range(MAX_QUORUM_ROLES + 1)}
        with pytest.raises(ValueError):
            _validate_quorum_roles(roles)


class TestAssignQuorumRoles:
    def test_simple(self):
        roles = {"build": [("i", "a")]}
        assert _assign_quorum_roles(roles, [("i", "a")]) == {"build": ("i", "a")}

    def test_disjoint(self):
        roles = {
            "build": [("i", "a")],
            "review": [("i", "b")],
        }
        assert _assign_quorum_roles(roles, [("i", "b"), ("i", "a")]) == {
            "build": ("i", "a"),
            "review": ("i", "b"),
        }

    def test_no_signer(self):
        roles = {"build": [("i", "a")]}
        assert _assign_quorum_roles(roles, []) is None

    def test_one_signer_two_roles(self):
        roles = {"build": [("i", "a")], "review": [("i", "a")]}
        assert _assign_quorum_roles(roles, [("i", "a")]) is None

    def test_order_independent(self):
        roles = {
            "build": [("i", "a")],
            "review": [("i", "b")],
        }
        signers = [("i", "a"), ("i", "b")]
        assert _assign_quorum_roles(roles, signers) is not None
        assert (
            _assign_quorum_roles(
                dict(reversed(list(roles.items()))), list(reversed(signers))
            )
            is not None
        )

    def test_overlapping_candidates_need_backtracking(self):
        # A greedy assignment that hands `shared` to `r1` would leave `r2`
        # without a signer; a correct matching must backtrack.
        roles = {
            "r1": [("i", "shared"), ("i", "only1")],
            "r2": [("i", "shared")],
        }
        signers = [("i", "shared"), ("i", "only1")]
        assignment = _assign_quorum_roles(roles, signers)
        assert assignment is not None
        assert assignment["r2"] == ("i", "shared")
        assert assignment["r1"] == ("i", "only1")

    def test_issuer_distinguishes_signers(self):
        # Same SAN, different issuer: two distinct signers.
        roles = {
            "build": [("i1", "a")],
            "review": [("i2", "a")],
        }
        assert _assign_quorum_roles(roles, [("i1", "a"), ("i2", "a")]) is not None


class TestCertificateIdentityExtraction:
    def test_email(self):
        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(
            issuer="https://issuer",
            sans=[RFC822Name("a@example.com")],
        )
        assert _certificate_single_identity(cert) == ("https://issuer", "a@example.com")

    def test_uri(self):
        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(
            issuer="https://issuer",
            sans=[UniformResourceIdentifier("https://example.com/wf@refs/tags/v1")],
        )
        assert _certificate_single_identity(cert) == (
            "https://issuer",
            "https://example.com/wf@refs/tags/v1",
        )

    def test_other_name(self):
        from pyasn1.codec.der.encoder import encode as der_encode
        from pyasn1.type.char import UTF8String

        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(
            issuer="https://issuer",
            sans=[
                OtherName(
                    ObjectIdentifier("1.3.6.1.4.1.57264.1.7"),
                    der_encode(UTF8String("other@example.com")),
                )
            ],
        )
        assert _certificate_single_identity(cert) == (
            "https://issuer",
            "other@example.com",
        )

    def test_two_sans_rejected(self):
        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(
            issuer="https://issuer",
            sans=[RFC822Name("a@example.com"), RFC822Name("b@example.com")],
        )
        assert _certificate_single_identity(cert) is None

    def test_duplicate_san_ok(self):
        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(
            issuer="https://issuer",
            sans=[RFC822Name("a@example.com"), RFC822Name("a@example.com")],
        )
        assert _certificate_single_identity(cert) == ("https://issuer", "a@example.com")

    def test_missing_issuer_rejected(self):
        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(issuer=None, sans=[RFC822Name("a@example.com")])
        assert _certificate_single_identity(cert) is None

    def test_empty_issuer_rejected(self):
        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(issuer="", sans=[RFC822Name("a@example.com")])
        assert _certificate_single_identity(cert) is None

    def test_no_san_rejected(self):
        from sigstore.verify.policy import _certificate_single_identity

        cert = _make_cert(issuer="https://issuer", sans=[])
        assert _certificate_single_identity(cert) is None


class TestVerifyQuorumWithFixtures:
    """End-to-end tests using the repository's offline bundles."""

    @pytest.fixture
    def verifier(self, asset) -> Verifier:
        verifier = Verifier.staging(offline=True)
        authority = CertificateAuthority.from_json(asset("tsa/ca.json").as_posix())
        verifier._trusted_root._inner.timestamp_authorities = [authority._inner]
        return verifier

    @staticmethod
    def _bundle(asset, name: str) -> Bundle:
        return Bundle.from_json(asset(name).read_bytes())

    def test_single_role(self, verifier, asset):
        from sigstore.verify.policy import (
            _certificate_single_identity,
        )

        bundle = self._bundle(asset, "bundle.txt.sigstore")
        input_ = asset("bundle.txt").read_bytes()
        identity = _certificate_single_identity(bundle.signing_certificate)

        assignment = verifier.verify_quorum(
            input_, [bundle], {"build": [[identity[0], identity[1]]]}
        )
        assert assignment == {"build": identity}

    def test_two_roles_two_signers(self, verifier, asset):
        bundles = [
            self._bundle(asset, "bundle.txt.sigstore"),
            self._bundle(asset, "tsa/bundle.txt.sigstore"),
        ]
        input_ = asset("bundle.txt").read_bytes()

        roles = {
            "build": [["https://github.com/login/oauth", "a@tny.town"]],
            "review": [
                [
                    "https://accounts.google.com",
                    "alexis.challande@trailofbits.com",
                ]
            ],
        }

        assignment = verifier.verify_quorum(input_, bundles, roles)
        assert assignment["build"] == ("https://github.com/login/oauth", "a@tny.town")
        assert assignment["review"] == (
            "https://accounts.google.com",
            "alexis.challande@trailofbits.com",
        )

        # Order-independence.
        assert (
            verifier.verify_quorum(
                input_, list(reversed(bundles)), dict(reversed(list(roles.items())))
            )
            == assignment
        )

    def test_insufficient_signers(self, verifier, asset):
        bundles = [self._bundle(asset, "bundle.txt.sigstore")]
        input_ = asset("bundle.txt").read_bytes()

        roles = {
            "build": [["https://github.com/login/oauth", "a@tny.town"]],
            "review": [
                [
                    "https://accounts.google.com",
                    "alexis.challande@trailofbits.com",
                ]
            ],
        }
        with pytest.raises(VerificationError, match="quorum not met"):
            verifier.verify_quorum(input_, bundles, roles)

    def test_candidate_not_in_role_list(self, verifier, asset):
        bundle = self._bundle(asset, "bundle.txt.sigstore")
        input_ = asset("bundle.txt").read_bytes()

        roles = {"build": [["https://github.com/login/oauth", "someone-else"]]}
        with pytest.raises(VerificationError, match="quorum not met"):
            verifier.verify_quorum(input_, [bundle], roles)

    def test_wrong_input_skipped(self, verifier, asset):
        # bundle_v3.txt was signed over a different artifact; it must not
        # contribute a signer for bundle.txt's digest.
        bundle = self._bundle(asset, "bundle_v3.txt.sigstore")
        input_ = asset("bundle.txt").read_bytes()

        with pytest.raises(VerificationError, match="quorum not met"):
            verifier.verify_quorum(
                input_,
                [bundle],
                {
                    "build": [
                        ["https://github.com/login/oauth", "william@yossarian.net"]
                    ]
                },
            )

    def test_duplicate_identity_counts_once(self, verifier, asset):
        # The same signer appearing in two bundles only fills one role.
        bundle = self._bundle(asset, "bundle.txt.sigstore")
        input_ = asset("bundle.txt").read_bytes()

        roles = {
            "build": [["https://github.com/login/oauth", "a@tny.town"]],
            "review": [["https://github.com/login/oauth", "a@tny.town"]],
        }
        with pytest.raises(VerificationError, match="quorum not met"):
            verifier.verify_quorum(input_, [bundle, bundle], roles)

    def test_hashed_input_accepted(self, verifier, asset):
        from sigstore._utils import sha256_digest

        bundle = self._bundle(asset, "bundle.txt.sigstore")
        hashed = sha256_digest(asset("bundle.txt").read_bytes())

        assignment = verifier.verify_quorum(
            hashed,
            [bundle],
            {"build": [["https://github.com/login/oauth", "a@tny.town"]]},
        )
        assert assignment == {"build": ("https://github.com/login/oauth", "a@tny.town")}

    def test_empty_bundles(self, verifier, asset):
        input_ = asset("bundle.txt").read_bytes()
        with pytest.raises(VerificationError, match="quorum not met"):
            verifier.verify_quorum(
                input_,
                [],
                {"build": [["https://github.com/login/oauth", "a@tny.town"]]},
            )


class TestSharedBinding:
    """
    Verify that the artifact/DSSE dispatch used by identity, github and quorum
    binds the correct input in each case.
    """

    @staticmethod
    def _verifier() -> Verifier:
        return Verifier.staging(offline=True)

    def test_dsse_subject_matches(self, monkeypatch):
        import hashlib

        from sigstore import dsse
        from sigstore.verify import policy

        # Build a real in-toto statement bound to some digest, and a stub
        # verifier that returns it for DSSE bundles.
        payload = (
            '{"_type":"https://in-toto.io/Statement/v1",'
            '"subject":[{"name":"a","digest":{"sha256":"'
            + hashlib.sha256(b"data").hexdigest()
            + '"}}],'
            '"predicateType":"https://example.com/p"}'
        ).encode()

        verifier = self._verifier()

        def fake_verify_dsse(bundle, policy):
            return (dsse.Envelope._TYPE, payload)

        monkeypatch.setattr(verifier, "verify_dsse", fake_verify_dsse)

        import pretend

        bundle = pretend.stub(_dsse_envelope=object())
        statement = verifier._verify_artifact_or_dsse(
            b"data", bundle, policy.UnsafeNoOp()
        )
        assert statement is not None

    def test_dsse_subject_mismatch(self, monkeypatch):
        import hashlib

        import pretend

        from sigstore import dsse
        from sigstore.errors import VerificationError
        from sigstore.verify import policy

        payload = (
            '{"_type":"https://in-toto.io/Statement/v1",'
            '"subject":[{"name":"a","digest":{"sha256":"'
            + hashlib.sha256(b"other").hexdigest()
            + '"}}],'
            '"predicateType":"https://example.com/p"}'
        ).encode()

        verifier = self._verifier()
        monkeypatch.setattr(
            verifier,
            "verify_dsse",
            lambda bundle, policy: (dsse.Envelope._TYPE, payload),
        )

        bundle = pretend.stub(_dsse_envelope=object())
        with pytest.raises(VerificationError, match="no subject for digest"):
            verifier._verify_artifact_or_dsse(b"data", bundle, policy.UnsafeNoOp())

    def test_dsse_wrong_payload_type(self, monkeypatch):
        import pretend

        from sigstore.errors import VerificationError
        from sigstore.verify import policy

        verifier = self._verifier()
        monkeypatch.setattr(
            verifier, "verify_dsse", lambda bundle, policy: ("text/plain", b"{}")
        )

        bundle = pretend.stub(_dsse_envelope=object())
        with pytest.raises(VerificationError, match="expected JSON payload"):
            verifier._verify_artifact_or_dsse(b"data", bundle, policy.UnsafeNoOp())


class TestVerifyQuorumValidation:
    def test_invalid_roles_raise_value_error(self):
        verifier = Verifier.staging(offline=True)
        with pytest.raises(ValueError):
            verifier.verify_quorum(b"data", [], {})


class TestFailedBundleSkipped:
    def test_verification_error_skips_bundle(self, monkeypatch, asset):
        """Bundles that fail verification are ignored, not fatal."""
        verifier = Verifier.staging(offline=True)
        authority = CertificateAuthority.from_json(asset("tsa/ca.json").as_posix())
        verifier._trusted_root._inner.timestamp_authorities = [authority._inner]

        good = Bundle.from_json(asset("bundle.txt.sigstore").read_bytes())
        bad = Bundle.from_json(asset("bundle_v3.txt.sigstore").read_bytes())
        input_ = asset("bundle.txt").read_bytes()

        roles = {"build": [["https://github.com/login/oauth", "a@tny.town"]]}
        # `bad` fails to verify against `input_`, but `good` succeeds.
        assignment = verifier.verify_quorum(input_, [bad, good], roles)
        assert assignment == {"build": ("https://github.com/login/oauth", "a@tny.town")}


class _ReadOnlyStream:
    """A binary stream that only exposes `read(size)`."""

    def __init__(self, data: bytes, *, max_chunk: int = 128 * 1024):
        self._data = data
        self._offset = 0
        self._max_chunk = max_chunk
        self.closed = False
        self.requests: list[int] = []

    def read(self, size: int) -> bytes:
        assert not self.closed
        self.requests.append(size)
        n = min(size, self._max_chunk)
        chunk = self._data[self._offset : self._offset + n]
        self._offset += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class TestStreamingInput:
    """`verify_quorum` accepts streams exposing only `read(size)`."""

    @pytest.fixture
    def verifier(self, asset) -> Verifier:
        verifier = Verifier.staging(offline=True)
        authority = CertificateAuthority.from_json(asset("tsa/ca.json").as_posix())
        verifier._trusted_root._inner.timestamp_authorities = [authority._inner]
        return verifier

    def test_read_only_stream(self, verifier, asset):
        bundle = Bundle.from_json(asset("bundle.txt.sigstore").read_bytes())
        stream = _ReadOnlyStream(asset("bundle.txt").read_bytes())

        assignment = verifier.verify_quorum(
            stream,
            [bundle],
            {"build": [["https://github.com/login/oauth", "a@tny.town"]]},
        )
        assert assignment == {"build": ("https://github.com/login/oauth", "a@tny.town")}
        # The caller's stream is neither rewound nor closed, and every request
        # was bounded.
        assert not stream.closed
        assert all(size <= 128 * 1024 for size in stream.requests)

    def test_short_reads(self, verifier, asset):
        bundle = Bundle.from_json(asset("bundle.txt.sigstore").read_bytes())
        stream = _ReadOnlyStream(asset("bundle.txt").read_bytes(), max_chunk=7)

        assignment = verifier.verify_quorum(
            stream,
            [bundle],
            {"build": [["https://github.com/login/oauth", "a@tny.town"]]},
        )
        assert assignment == {"build": ("https://github.com/login/oauth", "a@tny.town")}

    def test_oserror_while_hashing_propagates(self, verifier, asset):
        bundle = Bundle.from_json(asset("bundle.txt.sigstore").read_bytes())

        class _BrokenStream:
            def __init__(self):
                self.calls = 0

            def read(self, size: int) -> bytes:
                self.calls += 1
                if self.calls == 1:
                    return b"x" * size
                raise OSError("boom")

        with pytest.raises(OSError, match="boom"):
            verifier.verify_quorum(
                _BrokenStream(),
                [bundle],
                {"build": [["https://github.com/login/oauth", "a@tny.town"]]},
            )


class TestOnePassBundles:
    """`bundles` may be a one-pass iterable, consumed lazily."""

    def test_generator(self, asset):
        verifier = Verifier.staging(offline=True)
        authority = CertificateAuthority.from_json(asset("tsa/ca.json").as_posix())
        verifier._trusted_root._inner.timestamp_authorities = [authority._inner]

        bundles = (
            Bundle.from_json(asset(name).read_bytes())
            for name in ("bundle.txt.sigstore", "tsa/bundle.txt.sigstore")
        )
        roles = {
            "build": [["https://github.com/login/oauth", "a@tny.town"]],
            "review": [
                ["https://accounts.google.com", "alexis.challande@trailofbits.com"]
            ],
        }

        assignment = verifier.verify_quorum(
            asset("bundle.txt").read_bytes(), bundles, roles
        )
        assert assignment["build"] == ("https://github.com/login/oauth", "a@tny.town")
        assert assignment["review"] == (
            "https://accounts.google.com",
            "alexis.challande@trailofbits.com",
        )

    def test_oserror_from_bundle_iterator_propagates(self, monkeypatch):
        import pretend

        from sigstore.verify import verifier as verifier_module

        verifier = Verifier.staging(offline=True)

        # Avoid needing a real bundle to reach the iterator's failure.
        monkeypatch.setattr(
            verifier, "_verify_bundle_against_input", lambda hashed, bundle: None
        )
        monkeypatch.setattr(
            verifier_module, "_certificate_single_identity", lambda cert: ("i", "x")
        )

        def _bundles():
            yield pretend.stub(signing_certificate=pretend.stub())
            raise OSError("boom")

        with pytest.raises(OSError, match="boom"):
            verifier.verify_quorum(b"data", _bundles(), {"build": [["i", "x"]]})

    def test_previous_bundle_released_before_next(self, monkeypatch):
        """
        The verifier must not hold onto a bundle (nor its body, certificate,
        or signature) while pulling the next one from the iterator.
        """
        import weakref

        import pretend

        from sigstore.verify import verifier as verifier_module

        verifier = Verifier.staging(offline=True)
        monkeypatch.setattr(
            verifier, "_verify_bundle_against_input", lambda hashed, bundle: None
        )
        monkeypatch.setattr(
            verifier_module, "_certificate_single_identity", lambda cert: cert._id
        )

        identities = [("i", "a"), ("i", "b")]
        refs: list[weakref.ref] = []
        alive_at_pull: list[bool] = []

        def _bundles():
            for identity in identities:
                # Any bundle yielded earlier must already be unreachable by the
                # time the verifier pulls the next one.
                alive_at_pull.extend(ref() is not None for ref in refs)
                bundle = pretend.stub(
                    signing_certificate=pretend.stub(_id=identity),
                )
                refs.append(weakref.ref(bundle))
                yield bundle
                del bundle

        assignment = verifier.verify_quorum(
            b"data",
            _bundles(),
            {"build": [("i", "a")], "review": [("i", "b")]},
        )
        assert assignment == {"build": ("i", "a"), "review": ("i", "b")}

        # The verifier released the first bundle before asking for the
        # second, and holds none of them after the loop.
        assert alive_at_pull == [False]
        assert all(ref() is None for ref in refs)


class TestMixedArtifactAndDsse:
    """
    Artifact (hashedrekord) and DSSE bundles may be mixed within a quorum.
    """

    def test_mixed_bundles(self, monkeypatch, asset):
        import hashlib

        import pretend

        from sigstore import dsse
        from sigstore.verify import verifier as verifier_module

        verifier = Verifier.staging(offline=True)

        good = ("https://github.com/login/oauth", "a@tny.town")
        other = ("https://accounts.google.com", "reviewer@example.com")

        input_ = asset("bundle.txt").read_bytes()

        # The artifact path binds via `verify_artifact`; the DSSE path returns
        # an in-toto statement whose subject binds the input digest.
        def fake_verify_artifact(input_, bundle, policy):
            return None

        payload = (
            '{"_type":"https://in-toto.io/Statement/v1",'
            '"subject":[{"name":"x","digest":{"sha256":"'
            + hashlib.sha256(input_).hexdigest()
            + '"}}],'
            '"predicateType":"https://example.com/p"}'
        ).encode()

        def fake_verify_dsse(bundle, policy):
            return (dsse.Envelope._TYPE, payload)

        monkeypatch.setattr(verifier, "verify_artifact", fake_verify_artifact)
        monkeypatch.setattr(verifier, "verify_dsse", fake_verify_dsse)

        # Two fake bundles, one dispatching to the artifact path and one to
        # the DSSE path, each reporting a distinct signing identity.
        artifact_bundle = pretend.stub(
            _dsse_envelope=None,
            signing_certificate=pretend.stub(_quorum_identity=good),
        )
        dsse_bundle = pretend.stub(
            _dsse_envelope=object(),
            signing_certificate=pretend.stub(_quorum_identity=other),
        )

        def fake_identity(cert):
            return cert._quorum_identity

        monkeypatch.setattr(
            verifier_module, "_certificate_single_identity", fake_identity
        )

        roles = {"build": [list(good)], "review": [list(other)]}
        assignment = verifier.verify_quorum(
            input_, [artifact_bundle, dsse_bundle], roles
        )
        assert assignment == {"build": good, "review": other}
