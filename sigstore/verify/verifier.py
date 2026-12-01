# Copyright 2022 The Sigstore Authors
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
Verification API machinery.
"""

from __future__ import annotations

import base64
import logging
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import IO, cast

import rekor_types
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ExtendedKeyUsage, KeyUsage
from cryptography.x509.oid import ExtendedKeyUsageOID
from OpenSSL.crypto import (
    X509,
    X509Store,
    X509StoreContext,
    X509StoreContextError,
    X509StoreFlags,
)
from pydantic import ValidationError
from rfc3161_client import TimeStampResponse, VerifierBuilder
from rfc3161_client import VerificationError as Rfc3161VerificationError

from sigstore import dsse
from sigstore._internal.rekor import _hashedrekord_from_parts
from sigstore._internal.rekor.client import RekorClient
from sigstore._internal.sct import (
    verify_sct,
)
from sigstore._internal.timestamp import TimestampSource, TimestampVerificationResult
from sigstore._internal.trust import ClientTrustConfig, KeyringPurpose, TrustedRoot
from sigstore._utils import base64_encode_pem_cert, sha256_digest
from sigstore.errors import Error, VerificationError
from sigstore.hashes import Hashed
from sigstore.models import Bundle
from sigstore.verify.policy import (
    VerificationPolicy,
    _certificate_single_identity,
    _SingleIdentityPolicy,
)

_logger = logging.getLogger(__name__)

# Limit the number of timestamps to prevent DoS
# From https://github.com/sigstore/sigstore-go/blob/e92142f0734064ebf6001f188b7330a1212245fe/pkg/verify/tsa.go#L29
MAX_ALLOWED_TIMESTAMP: int = 32

# When verifying a timestamp, this threshold represents the minimum number of required
# timestamps to consider a signature valid.
VERIFY_TIMESTAMP_THRESHOLD: int = 1

# The maximum number of roles that may participate in a quorum verification.
MAX_QUORUM_ROLES: int = 12


def _validate_quorum_roles(
    roles: Mapping[object, object],
) -> dict[str, list[tuple[str, str]]]:
    """
    Validate a quorum role policy, returning a normalized copy.

    A role policy is a mapping of non-empty role names to non-empty lists of
    `[issuer, identity]` pairs, where both members of each pair are
    non-empty strings. There must be between 1 and `MAX_QUORUM_ROLES` roles.

    Raises `ValueError` if the policy does not conform.
    """
    if not isinstance(roles, Mapping):
        raise ValueError("roles must be a mapping of role names to identity lists")

    if not 1 <= len(roles) <= MAX_QUORUM_ROLES:
        raise ValueError(
            f"roles must contain between 1 and {MAX_QUORUM_ROLES} roles "
            f"(got {len(roles)})"
        )

    validated: dict[str, list[tuple[str, str]]] = {}
    for name, candidates in roles.items():
        if not isinstance(name, str) or not name:
            raise ValueError("role names must be non-empty strings")

        if (
            isinstance(candidates, (str, bytes))
            or not isinstance(candidates, Sequence)
            or len(candidates) == 0
        ):
            raise ValueError(f"role {name!r} must have a non-empty list of identities")

        parsed: list[tuple[str, str]] = []
        for candidate in candidates:
            if (
                isinstance(candidate, (str, bytes))
                or not isinstance(candidate, Sequence)
                or len(candidate) != 2
            ):
                raise ValueError(
                    f"role {name!r} contains an invalid identity: expected "
                    "[issuer, identity]"
                )

            issuer, identity = candidate
            if (
                not isinstance(issuer, str)
                or not issuer
                or not isinstance(identity, str)
                or not identity
            ):
                raise ValueError(
                    f"role {name!r} contains an invalid identity: issuer and "
                    "identity must be non-empty strings"
                )

            parsed.append((issuer, identity))

        validated[name] = parsed

    return validated


def _assign_quorum_roles(
    roles: Mapping[str, Sequence[tuple[str, str]]],
    signers: Sequence[tuple[str, str]],
) -> dict[str, tuple[str, str]] | None:
    """
    Assign each role to exactly one matching signer, with each signer used at
    most once.

    Returns a mapping of role name to `(issuer, identity)` on success, or
    `None` if no complete assignment exists.

    A complete assignment exists if and only if the bipartite graph of roles
    and signers admits a matching that saturates every role. The result is
    therefore independent of the order of `roles` and `signers`.
    """
    role_names = list(roles)
    signer_list = list(signers)

    # Build the bipartite adjacency: each role can use any signer that
    # appears in its candidate list.
    adjacency: dict[str, list[int]] = {}
    for role in role_names:
        candidates = set(roles[role])
        adjacency[role] = [
            index for index, signer in enumerate(signer_list) if signer in candidates
        ]

    # `signer_to_role[i]` is the role currently assigned to signer `i`, or
    # `None` if the signer is unassigned.
    signer_to_role: list[str | None] = [None] * len(signer_list)

    def _augment(role: str, visited: list[bool]) -> bool:
        for index in adjacency[role]:
            if visited[index]:
                continue
            visited[index] = True
            incumbent = signer_to_role[index]
            if incumbent is None or _augment(incumbent, visited):
                signer_to_role[index] = role
                return True
        return False

    for role in role_names:
        if not _augment(role, [False] * len(signer_list)):
            return None

    return {
        role: signer_list[index]
        for index, role in enumerate(signer_to_role)
        if role is not None
    }


class _QuorumRoleMatcher:
    """
    Incremental maximum bipartite matching between role names and verified
    signers.

    Signers are fed in one at a time, in the order they are verified. Each
    signer is tentatively assigned to one of the roles it is eligible for,
    reassigning earlier signers (via augmenting paths) when necessary. The
    matching is maximum after every `add`, so a complete assignment is found
    whenever one exists, regardless of signer order.

    Only matched signers are retained (at most one per role, i.e. `R` for an
    `R`-role policy); unmatched signers are dropped immediately. Together with
    the role-to-candidate index derived from the policy, this keeps the state
    well within the `R^2` identity budget.
    """

    def __init__(self, roles: Mapping[str, Sequence[tuple[str, str]]]) -> None:
        """Build a matcher for the given role policy."""
        self._role_names = list(roles)

        # Index the policy's candidate identities by their `(issuer, SAN)`
        # pair, so that each verified signer can be looked up against the
        # roles it is eligible for without rescanning the policy.
        self._role_index: dict[tuple[str, str], list[str]] = {}
        for role, candidates in roles.items():
            for candidate in candidates:
                self._role_index.setdefault(candidate, []).append(role)

        self._role_to_signer: dict[str, tuple[str, str]] = {}
        self._signer_to_role: dict[tuple[str, str], str] = {}

    def add(self, signer: tuple[str, str]) -> bool:
        """
        Add `signer` to the matching, returning whether it is now matched.

        A signer that is already matched is the same person (e.g. after
        certificate rotation) and is not counted again.
        """
        if signer in self._signer_to_role:
            return True

        return self._augment(signer, set())

    def _augment(self, signer: tuple[str, str], visited: set[str]) -> bool:
        for role in self._role_index.get(signer, []):
            if role in visited:
                continue
            visited.add(role)

            incumbent = self._role_to_signer.get(role)
            if incumbent is None:
                self._role_to_signer[role] = signer
                self._signer_to_role[signer] = role
                return True
            if self._augment(incumbent, visited):
                # The incumbent has been moved to another role by the
                # recursive call; take over this one.
                self._role_to_signer[role] = signer
                self._signer_to_role[signer] = role
                return True

        return False

    @property
    def complete(self) -> bool:
        """Whether every role has been assigned a distinct signer."""
        return len(self._role_to_signer) == len(self._role_names)

    @property
    def assignment(self) -> dict[str, tuple[str, str]]:
        """The current role-to-signer assignment, in policy order."""
        return {role: self._role_to_signer[role] for role in self._role_names}


class Verifier:
    """
    The primary API for verification operations.
    """

    def __init__(self, *, rekor: RekorClient, trusted_root: TrustedRoot):
        """
        Create a new `Verifier`.

        `rekor` is a `RekorClient` capable of connecting to a Rekor instance
        containing logs for the file(s) being verified.

        `trusted_root` is the `TrustedRoot` object containing the root of trust
        for the verification process.
        """
        self._rekor = rekor
        self._fulcio_certificate_chain: list[X509] = [
            X509.from_cryptography(parent_cert)
            for parent_cert in trusted_root.get_fulcio_certs()
        ]
        self._trusted_root = trusted_root

    @classmethod
    def production(cls, *, offline: bool = False) -> Verifier:
        """
        Return a `Verifier` instance configured against Sigstore's production-level services.

        `offline` controls the Trusted Root refresh behavior: if `True`,
        the verifier uses the Trusted Root in the local TUF cache. If `False`,
        a TUF repository refresh is attempted.
        """
        return cls(
            rekor=RekorClient.production(),
            trusted_root=TrustedRoot.production(offline=offline),
        )

    @classmethod
    def staging(cls, *, offline: bool = False) -> Verifier:
        """
        Return a `Verifier` instance configured against Sigstore's staging-level services.

        `offline` controls the Trusted Root refresh behavior: if `True`,
        the verifier uses the Trusted Root in the local TUF cache. If `False`,
        a TUF repository refresh is attempted.
        """
        return cls(
            rekor=RekorClient.staging(),
            trusted_root=TrustedRoot.staging(offline=offline),
        )

    @classmethod
    def _from_trust_config(cls, trust_config: ClientTrustConfig) -> Verifier:
        """
        Create a `Verifier` from the given `ClientTrustConfig`.

        @api private
        """
        return cls(
            rekor=RekorClient(trust_config._inner.signing_config.tlog_urls[0]),
            trusted_root=trust_config.trusted_root,
        )

    def _verify_signed_timestamp(
        self, timestamp_response: TimeStampResponse, signature: bytes
    ) -> TimestampVerificationResult | None:
        """
        Verify a Signed Timestamp using the TSA provided by the Trusted Root.
        """
        cert_authorities = self._trusted_root.get_timestamp_authorities()
        for certificate_authority in cert_authorities:
            certificates = certificate_authority.certificates(allow_expired=True)

            builder = VerifierBuilder()
            for certificate in certificates:
                builder.add_root_certificate(certificate)

            verifier = builder.build()
            try:
                verifier.verify(timestamp_response, signature)
            except Rfc3161VerificationError as e:
                _logger.debug("Unable to verify Timestamp with CA.")
                _logger.exception(e)
                continue

            if (
                certificate_authority.validity_period_start
                and certificate_authority.validity_period_end
            ):
                if (
                    certificate_authority.validity_period_start
                    <= timestamp_response.tst_info.gen_time
                    < certificate_authority.validity_period_end
                ):
                    return TimestampVerificationResult(
                        source=TimestampSource.TIMESTAMP_AUTHORITY,
                        time=timestamp_response.tst_info.gen_time,
                    )

                _logger.debug(
                    "Unable to verify Timestamp because not in CA time range."
                )
            else:
                _logger.debug(
                    "Unable to verify Timestamp because no validity provided."
                )

        return None

    def _verify_timestamp_authority(
        self, bundle: Bundle
    ) -> list[TimestampVerificationResult]:
        """
        Verify that the given bundle has been timestamped by a trusted timestamp authority
        and that the timestamp is valid.

        Returns the number of valid signed timestamp in the bundle.
        """
        timestamp_responses = (
            bundle.verification_material.timestamp_verification_data.rfc3161_timestamps
        )
        if len(timestamp_responses) > MAX_ALLOWED_TIMESTAMP:
            msg = f"too many signed timestamp: {len(timestamp_responses)} > {MAX_ALLOWED_TIMESTAMP}"
            raise VerificationError(msg)

        if len(set(timestamp_responses)) != len(timestamp_responses):
            msg = "duplicate timestamp found"
            raise VerificationError(msg)

        # The Signer sends a hash of the signature as the messageImprint in a TimeStampReq
        # to the Timestamping Service
        signature_hash = sha256_digest(bundle.signature).digest
        verified_timestamps = [
            verified_timestamp
            for tsr in timestamp_responses
            if (
                verified_timestamp := self._verify_signed_timestamp(tsr, signature_hash)
            )
        ]

        return verified_timestamps

    def _establish_time(self, bundle: Bundle) -> list[TimestampVerificationResult]:
        """
        Establish the time for bundle verification.

        This method uses timestamps from two possible sources:
        1. RFC3161 signed timestamps from a Timestamping Authority (TSA)
        2. Transparency Log timestamps
        """
        verified_timestamps = []

        # If a timestamp from the timestamping service is available, the Verifier MUST
        # perform path validation using the timestamp from the Timestamping Service.
        if bundle.verification_material.timestamp_verification_data.rfc3161_timestamps:
            if not self._trusted_root.get_timestamp_authorities():
                msg = (
                    "no Timestamp Authorities have been provided to validate this "
                    "bundle but it contains a signed timestamp"
                )
                raise VerificationError(msg)

            timestamp_from_tsa = self._verify_timestamp_authority(bundle)
            if len(timestamp_from_tsa) < VERIFY_TIMESTAMP_THRESHOLD:
                msg = (
                    f"not enough timestamps validated to meet the validation "
                    f"threshold ({len(timestamp_from_tsa)}/{VERIFY_TIMESTAMP_THRESHOLD})"
                )
                raise VerificationError(msg)

            verified_timestamps.extend(timestamp_from_tsa)

        # If a timestamp from the Transparency Service is available, the Verifier MUST
        # perform path validation using the timestamp from the Transparency Service.
        # NOTE: We only include this timestamp if it's accompanied by an inclusion
        # promise that cryptographically binds it. We verify the inclusion promise
        # itself later, as part of log entry verification.
        if (
            timestamp := bundle.log_entry.integrated_time
        ) and bundle.log_entry.inclusion_promise:
            verified_timestamps.append(
                TimestampVerificationResult(
                    source=TimestampSource.TRANSPARENCY_SERVICE,
                    time=datetime.fromtimestamp(timestamp, tz=timezone.utc),
                )
            )
        return verified_timestamps

    def _verify_chain_at_time(
        self, certificate: X509, timestamp_result: TimestampVerificationResult
    ) -> list[X509]:
        """
        Verify the validity of the certificate chain at the given time.

        Raises a VerificationError if the chain can't be built or be verified.
        """
        # NOTE: The `X509Store` object cannot have its time reset once the `set_time`
        # method been called on it. To get around this, we construct a new one in each
        # call.
        store = X509Store()
        # NOTE: By explicitly setting the flags here, we ensure that OpenSSL's
        # PARTIAL_CHAIN default does not change on us. Enabling PARTIAL_CHAIN
        # would be strictly more conformant of OpenSSL, but we currently
        # *want* the "long" chain behavior of performing path validation
        # down to a self-signed root.
        store.set_flags(X509StoreFlags.X509_STRICT)
        for parent_cert_ossl in self._fulcio_certificate_chain:
            store.add_cert(parent_cert_ossl)

        store.set_time(timestamp_result.time)

        store_ctx = X509StoreContext(store, certificate)

        try:
            # get_verified_chain returns the full chain including the end-entity certificate
            # and chain should contain only CA certificates
            return store_ctx.get_verified_chain()[1:]
        except X509StoreContextError as e:
            raise VerificationError(f"failed to build chain: {e}")

    def _verify_common_signing_cert(
        self, bundle: Bundle, policy: VerificationPolicy
    ) -> None:
        """
        Performs the signing certificate verification steps that are shared between
        `verify_dsse` and `verify_artifact`.

        Raises `VerificationError` on all failures.
        """

        # In order to verify an artifact, we need to achieve the following:
        #
        # 0. Establish a time for the signature.
        # 1. Verify that the signing certificate chains to the root of trust
        #    and is valid at the time of signing.
        # 2. Verify the signing certificate's SCT.
        # 3. Verify that the signing certificate conforms to the Sigstore
        #    X.509 profile as well as the passed-in `VerificationPolicy`.
        # 4. Verify the inclusion proof and signed checkpoint for the log
        #    entry.
        # 5. Verify the inclusion promise for the log entry, if present.
        # 6. Verify the timely insertion of the log entry against the validity
        #    period for the signing certificate.
        # 7. Verify the signature and input against the signing certificate's
        #    public key.
        # 8. Verify the transparency log entry's consistency against the other
        #    materials, to prevent variants of CVE-2022-36056.
        #
        # This method performs steps (0) through (6) above. Its caller
        # MUST perform steps (7) and (8) separately, since they vary based on
        # the kind of verification being performed (i.e. hashedrekord, DSSE, etc.)

        cert = bundle.signing_certificate

        # NOTE: The `X509Store` object currently cannot have its time reset once the `set_time`
        # method been called on it. To get around this, we construct a new one for every `verify`
        # call.
        store = X509Store()
        # NOTE: By explicitly setting the flags here, we ensure that OpenSSL's
        # PARTIAL_CHAIN default does not change on us. Enabling PARTIAL_CHAIN
        # would be strictly more conformant of OpenSSL, but we currently
        # *want* the "long" chain behavior of performing path validation
        # down to a self-signed root.
        store.set_flags(X509StoreFlags.X509_STRICT)
        for parent_cert_ossl in self._fulcio_certificate_chain:
            store.add_cert(parent_cert_ossl)

        # (0): Establishing a Time for the Signature
        # First, establish a time for the signature. This timestamp is required to
        # validate the certificate chain, so this step comes first.
        # While this step is optional and only performed if timestamp data has been
        # provided within the bundle, providing a signed timestamp without a TSA to
        # verify it result in a VerificationError.
        verified_timestamps = self._establish_time(bundle)
        if not verified_timestamps:
            raise VerificationError("not enough sources of verified time")

        # (1): verify that the signing certificate is signed by the root
        #      certificate and that the signing certificate was valid at the
        #      time of signing.
        cert_ossl = X509.from_cryptography(cert)
        chain: list[X509] = []
        for vts in verified_timestamps:
            chain = self._verify_chain_at_time(cert_ossl, vts)

        # (2): verify the signing certificate's SCT.
        try:
            verify_sct(
                cert,
                [parent_cert.to_cryptography() for parent_cert in chain],
                self._trusted_root.ct_keyring(KeyringPurpose.VERIFY),
            )
        except VerificationError as e:
            raise VerificationError(f"failed to verify SCT on signing certificate: {e}")

        # (3): verify the signing certificate against the Sigstore
        #      X.509 profile and verify against the given `VerificationPolicy`.
        usage_ext = cert.extensions.get_extension_for_class(KeyUsage)
        if not usage_ext.value.digital_signature:
            raise VerificationError("Key usage is not of type `digital signature`")

        extended_usage_ext = cert.extensions.get_extension_for_class(ExtendedKeyUsage)
        if ExtendedKeyUsageOID.CODE_SIGNING not in extended_usage_ext.value:
            raise VerificationError("Extended usage does not contain `code signing`")

        policy.verify(cert)

        _logger.debug("Successfully verified signing certificate validity...")

        # (4): verify the inclusion proof and signed checkpoint for the
        #      log entry.
        # (5): verify the inclusion promise for the log entry, if present.
        entry = bundle.log_entry
        try:
            entry._verify(self._trusted_root.rekor_keyring(KeyringPurpose.VERIFY))
        except VerificationError as exc:
            raise VerificationError(f"invalid log entry: {exc}")

        # (6): verify that log entry was integrated circa the signing certificate's
        #      validity period.
        integrated_time = datetime.fromtimestamp(entry.integrated_time, tz=timezone.utc)
        if not (
            bundle.signing_certificate.not_valid_before_utc
            <= integrated_time
            <= bundle.signing_certificate.not_valid_after_utc
        ):
            raise VerificationError(
                "invalid signing cert: expired at time of Rekor entry"
            )

    def _verify_dsse_contents(self, bundle: Bundle) -> tuple[str, bytes]:
        """
        Performs steps (7) and (8) of DSSE verification for `bundle`.

        These steps verify the bundle's DSSE envelope against the signing
        certificate's public key, and check the consistency of the
        transparency log entry against the other bundle materials.

        Raises `VerificationError` on all failures.
        """
        envelope = bundle._dsse_envelope
        if envelope is None:
            raise VerificationError(
                "cannot perform DSSE verification on a bundle without a DSSE envelope"
            )

        # (7): verify the bundle's signature and DSSE envelope against the
        #      signing certificate's public key.
        signing_key = bundle.signing_certificate.public_key()
        signing_key = cast(ec.EllipticCurvePublicKey, signing_key)
        dsse._verify(signing_key, envelope)

        # (8): verify the consistency of the log entry's body against
        #      the other bundle materials.
        # NOTE: This is very slightly weaker than the consistency check
        # for hashedrekord entries, due to how inclusion is recorded for DSSE:
        # the included entry for DSSE includes an envelope hash that we
        # *cannot* verify, since the envelope is uncanonicalized JSON.
        # Instead, we manually pick apart the entry body below and verify
        # the parts we can (namely the payload hash and signature list).
        entry = bundle.log_entry
        try:
            entry_body = rekor_types.Dsse.model_validate_json(
                base64.b64decode(entry.body)
            )
        except ValidationError as exc:
            raise VerificationError(f"invalid DSSE log entry: {exc}")

        payload_hash = sha256_digest(envelope._inner.payload).digest.hex()
        if (
            entry_body.spec.root.payload_hash.algorithm  # type: ignore[union-attr]
            != rekor_types.dsse.Algorithm.SHA256
        ):
            raise VerificationError("expected SHA256 payload hash in DSSE log entry")
        if payload_hash != entry_body.spec.root.payload_hash.value:  # type: ignore[union-attr]
            raise VerificationError("log entry payload hash does not match bundle")

        # NOTE: Like `dsse._verify`: multiple signatures would be frivolous here,
        # but we handle them just in case the signer has somehow produced multiple
        # signatures for their envelope with the same signing key.
        signatures = [
            rekor_types.dsse.Signature(
                signature=base64.b64encode(signature.sig).decode(),
                verifier=base64_encode_pem_cert(bundle.signing_certificate),
            )
            for signature in envelope._inner.signatures
        ]
        if signatures != entry_body.spec.root.signatures:
            raise VerificationError("log entry signatures do not match bundle")

        return (envelope._inner.payload_type, envelope._inner.payload)

    def _verify_artifact_contents(self, input_: bytes | Hashed, bundle: Bundle) -> None:
        """
        Performs steps (7) and (8) of artifact verification for `bundle`
        against `input_`.

        These steps verify the bundle's signature against `input_` using the
        signing certificate's public key, and check the consistency of the
        transparency log entry against the other bundle materials.

        Raises `VerificationError` on all failures.
        """
        hashed_input = sha256_digest(input_)

        # (7): verify that the signature was signed by the public key in the signing certificate.
        try:
            signing_key = bundle.signing_certificate.public_key()
            signing_key = cast(ec.EllipticCurvePublicKey, signing_key)
            signing_key.verify(
                bundle._inner.message_signature.signature,
                hashed_input.digest,
                ec.ECDSA(hashed_input._as_prehashed()),
            )
        except InvalidSignature:
            raise VerificationError("Signature is invalid for input")

        _logger.debug("Successfully verified signature...")

        # (8): verify the consistency of the log entry's body against
        #      the other bundle materials (and input being verified).
        entry = bundle.log_entry

        expected_body = _hashedrekord_from_parts(
            bundle.signing_certificate,
            bundle._inner.message_signature.signature,
            hashed_input,
        )
        actual_body = rekor_types.Hashedrekord.model_validate_json(
            base64.b64decode(entry.body)
        )
        if expected_body != actual_body:
            raise VerificationError(
                "transparency log entry is inconsistent with other materials"
            )

    def verify_dsse(
        self, bundle: Bundle, policy: VerificationPolicy
    ) -> tuple[str, bytes]:
        """
        Verifies an bundle's DSSE envelope, returning the encapsulated payload
        and its content type.

        This method is only for DSSE-enveloped payloads. To verify
        an arbitrary input against a bundle, use the `verify_artifact`
        method.

        `bundle` is the Sigstore `Bundle` to both verify and verify against.

        `policy` is the `VerificationPolicy` to verify against.

        Returns a tuple of `(type, payload)`, where `type` is the payload's
        type as encoded in the DSSE envelope and `payload` is the raw `bytes`
        of the payload. No validation of either `type` or `payload` is
        performed; users of this API **must** assert that `type` is known
        to them before proceeding to handle `payload` in an application-dependent
        manner.
        """

        # (1) through (6) are performed by `_verify_common_signing_cert`.
        self._verify_common_signing_cert(bundle, policy)

        # (7) and (8) are performed by `_verify_dsse_contents`.
        return self._verify_dsse_contents(bundle)

    def verify_artifact(
        self,
        input_: bytes | Hashed,
        bundle: Bundle,
        policy: VerificationPolicy,
    ) -> None:
        """
        Public API for verifying.

        `input_` is the input to verify, either as a buffer of contents or as
        a prehashed `Hashed` object.

        `bundle` is the Sigstore `Bundle` to verify against.

        `policy` is the `VerificationPolicy` to verify against.

        On failure, this method raises `VerificationError`.
        """

        # (1) through (6) are performed by `_verify_common_signing_cert`.
        self._verify_common_signing_cert(bundle, policy)

        # (7) and (8) are performed by `_verify_artifact_contents`.
        self._verify_artifact_contents(input_, bundle)

    def verify_quorum(
        self,
        input_: bytes | Hashed | IO[bytes],
        bundles: Iterable[Bundle],
        roles: Mapping[str, Sequence[Sequence[str]]],
    ) -> dict[str, tuple[str, str]]:
        """
        Verify a quorum of signatures over a single input.

        `input_` is the input to verify, either as a buffer of contents, as a
        prehashed `Hashed` object, or as a binary stream exposing `read(size)`.
        A stream is hashed from its current position: it is read in chunks of
        at most 128 KiB, never rewound, consumed with a single unbounded read,
        or closed. Callers remain responsible for the stream's lifetime.

        `bundles` is an iterable of Sigstore `Bundle`s. It is consumed lazily
        and may be a one-pass iterable (e.g. a generator): each bundle is
        verified and released before the next one is retrieved, so at most one
        bundle's body, certificate, and signature are held at a time. Both
        artifact (hashedrekord) and DSSE bundles are accepted, and may be
        mixed freely.

        `roles` is a mapping of role names to candidate identities. Each
        candidate identity is an `[issuer, identity]` pair, where both members
        are non-empty strings. Each role must be assigned to exactly one
        identity drawn from its candidate list, and each identity (as
        distinguished by its `(issuer, SAN)` pair) may fill at most one role.

        Every bundle is verified using the same rules as `verify_artifact`/
        `verify_dsse`, including binding to `input_`: for artifact bundles the
        input's digest is checked directly, while for DSSE bundles the in-toto
        statement's SHA-256 subject must match the input. Bundles that fail
        verification are ignored and do not contribute a signer; the same
        `(issuer, SAN)` identity appearing across multiple bundles (e.g. due
        to certificate rotation) only counts once.

        Verification succeeds if a complete assignment of roles to verified
        signers exists; neither the order of `bundles` nor of `roles` affects
        the outcome. On success, a mapping of role name to `(issuer, identity)`
        is returned. If no complete assignment exists, `VerificationError` is
        raised.

        `ValueError` is raised if `roles` does not conform to the policy
        format described above. `OSError`s raised while reading `input_` or
        while retrieving the next bundle from `bundles` propagate unchanged.
        """
        validated_roles = _validate_quorum_roles(cast(Mapping[object, object], roles))

        hashed_input = sha256_digest(input_)

        # The matcher retains at most R verified identities across bundles,
        # where R is the number of roles (one per matched role), which is
        # comfortably within the R^2 identity budget. Unmatched signers are
        # dropped immediately, so an arbitrarily long bundle stream cannot
        # grow our memory usage. (Any augmenting path must start at the newly
        # seen signer and only pass through already-matched signers, so
        # previously unmatched signers are never needed to preserve
        # completeness.)
        matcher = _QuorumRoleMatcher(validated_roles)

        # Iterate manually so that the previous bundle is explicitly released
        # before the next one is pulled from the caller's (possibly one-pass)
        # iterator. Verification must not keep a reference to a bundle once
        # it's been processed.
        bundle_iterator = iter(bundles)
        while True:
            try:
                bundle = next(bundle_iterator)
            except StopIteration:
                break

            identity: tuple[str, str] | None = None
            try:
                self._verify_bundle_against_input(hashed_input, bundle)
                identity = _certificate_single_identity(bundle.signing_certificate)
            except (Error, ValueError) as exc:
                # Bundles that fail verification (including malformed log
                # entry bodies) don't participate in the quorum.
                _logger.debug(
                    f"quorum: ignoring bundle that failed verification: {exc}"
                )
            finally:
                # Drop the bundle's body, certificate, and signature before
                # retrieving the next one.
                del bundle

            if identity is None:
                _logger.debug(
                    "quorum: ignoring bundle whose certificate has no unambiguous "
                    "signing identity"
                )
                continue

            # NOTE: `identity` is `(issuer, SAN)`. A signer that is already
            # matched is the same person (e.g. after certificate rotation) and
            # does not increase the count; the matcher recognizes it.
            matcher.add(identity)

        if not matcher.complete:
            raise VerificationError(
                "quorum not met: no complete assignment of roles to verified signers"
            )

        return matcher.assignment

    def _verify_artifact_or_dsse(
        self,
        input_: bytes | Hashed,
        bundle: Bundle,
        policy: VerificationPolicy,
    ) -> dsse.Statement | None:
        """
        Verify `bundle` against `input_`, dispatching on the bundle's inner
        type.

        For artifact (hashedrekord) bundles, the input's digest is bound to the
        signature and log entry. For DSSE bundles, the encapsulated in-toto
        statement is verified and must contain a subject whose SHA-256 digest
        matches `input_`.

        Returns the verified in-toto `Statement` for DSSE bundles, or `None`
        for artifact bundles. Raises `VerificationError` on failure.

        This is the single binding path used by `verify identity`,
        `verify github`, and `verify_quorum`.
        """
        hashed_input = sha256_digest(input_)

        if bundle._dsse_envelope is not None:
            type_, payload = self.verify_dsse(bundle=bundle, policy=policy)
            if type_ != dsse.Envelope._TYPE:
                raise VerificationError(f"expected JSON payload for DSSE, got {type_}")

            statement = dsse.Statement(payload)
            if not statement._matches_digest(hashed_input):
                raise VerificationError(
                    "in-toto statement has no subject for digest "
                    f"{hashed_input.digest.hex()}"
                )
            return statement
        else:
            self.verify_artifact(
                input_=hashed_input,
                bundle=bundle,
                policy=policy,
            )
            return None

    def _verify_bundle_against_input(
        self, hashed_input: Hashed, bundle: Bundle
    ) -> None:
        """
        Verify `bundle` against `hashed_input` for quorum purposes.

        Per-certificate identity is checked separately by the quorum
        machinery, so this only enforces that the certificate carries a single,
        unambiguous identity. Binding to the input uses the same path as
        `verify identity` and `verify github`.
        """
        self._verify_artifact_or_dsse(
            input_=hashed_input,
            bundle=bundle,
            policy=_SingleIdentityPolicy(),
        )
