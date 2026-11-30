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
import copy
import logging
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, cast

import rekor_types
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import Certificate, ExtendedKeyUsage, KeyUsage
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
from sigstore_protobuf_specs.dev.sigstore.trustroot.v1 import (
    TrustedRoot as _TrustedRoot,
)

from sigstore import dsse
from sigstore._internal.rekor import _hashedrekord_from_parts
from sigstore._internal.rekor.client import RekorClient
from sigstore._internal.sct import (
    verify_sct,
)
from sigstore._internal.timestamp import TimestampSource, TimestampVerificationResult
from sigstore._internal.trust import ClientTrustConfig, KeyringPurpose, TrustedRoot
from sigstore._utils import base64_encode_pem_cert, sha256_digest
from sigstore.errors import Error, MetadataError, VerificationError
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

# Sentinel for `_TrustEpochOverride`: no quorum-scoped configuration snapshot
# is active on the current thread.
_NO_EPOCH_OVERRIDE: Any = object()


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


class _TrustEpoch:
    """
    A single trust epoch: a half-open interval of time (`start` inclusive,
    `end` exclusive, both as UTC Unix timestamps in whole seconds) together
    with the Sigstore trusted root that is authoritative for it.
    """

    def __init__(self, *, start: int, end: int, trusted_root: TrustedRoot) -> None:
        """
        Create a new `_TrustEpoch`.

        @api private
        """
        self.start = start
        self.end = end
        self.trusted_root = trusted_root
        self._start_time = datetime.fromtimestamp(start, tz=timezone.utc)
        self._end_time = datetime.fromtimestamp(end, tz=timezone.utc)

        # An epoch whose root yields no Fulcio certificates can never
        # verify a bundle; that is a verification-time outcome, not a
        # configuration error.
        try:
            fulcio_certs = trusted_root.get_fulcio_certs()
        except MetadataError:
            fulcio_certs = []
        self._fulcio_certificate_chain: list[X509] = [
            X509.from_cryptography(cert) for cert in fulcio_certs
        ]

    def _contains(self, time: datetime) -> bool:
        """
        Return `True` if `time` falls within this epoch's interval.
        """
        return self._start_time <= time < self._end_time

    def __str__(self) -> str:
        return f"[{self.start}, {self.end})"


def _validate_trust_epochs(
    epochs: Sequence[Mapping[str, Any]],
) -> tuple[_TrustEpoch, ...]:
    """
    Validate a trust epoch configuration, returning an immutable copy.

    A trust epoch configuration is a non-empty list of objects, each with
    exactly three members:

    * `start` and `end`: the epoch's half-open time interval, as UTC Unix
      timestamps in whole seconds (`start` inclusive, `end` exclusive);
    * `root`: a Sigstore `TrustedRoot` JSON object.

    Intervals may be unordered and may contain gaps, but must not overlap
    or be empty. Booleans are not valid time endpoints.

    The returned configuration shares no mutable state with `epochs`:
    subsequent caller-side mutations of the list or its nested objects do
    not affect it.

    Raises `ValueError` if the configuration does not conform.
    """
    # NOTE: `epochs` is checked defensively, as runtime callers (such as
    # the CLI's JSON parser) may not honor the annotated type.
    candidate: object = epochs
    if (
        isinstance(candidate, (str, bytes))
        or not isinstance(candidate, Sequence)
        or len(candidate) == 0
    ):
        raise ValueError("trust epochs must be a non-empty list")

    parsed: list[_TrustEpoch] = []
    for index, item in enumerate(candidate):
        if not isinstance(item, Mapping):
            raise ValueError(f"trust epoch {index}: must be an object")

        missing = {"start", "end", "root"} - set(item)
        if missing:
            raise ValueError(f"trust epoch {index}: missing keys: {sorted(missing)}")
        unknown = set(item) - {"start", "end", "root"}
        if unknown:
            raise ValueError(f"trust epoch {index}: unknown keys: {sorted(unknown)}")

        start, end, root = item["start"], item["end"], item["root"]
        for name, value in (("start", start), ("end", end)):
            # NOTE: `bool` is a subclass of `int`, but booleans are not
            # valid time endpoints.
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(
                    f"trust epoch {index}: {name} must be a Unix timestamp "
                    "in whole seconds"
                )

        if not isinstance(root, Mapping):
            raise ValueError(
                f"trust epoch {index}: root must be a Sigstore TrustedRoot JSON object"
            )

        # Deep-copy the caller's root object, so that later caller-side
        # mutations cannot affect the loaded configuration.
        try:
            trusted_root = TrustedRoot(
                _TrustedRoot().from_dict(copy.deepcopy(dict(root)))
            )
        except Exception as exc:
            raise ValueError(
                f"trust epoch {index}: invalid trusted root: {exc}"
            ) from exc

        try:
            epoch = _TrustEpoch(start=start, end=end, trusted_root=trusted_root)
        except (OverflowError, ValueError, OSError) as exc:
            raise ValueError(
                f"trust epoch {index}: invalid time endpoint: {exc}"
            ) from exc

        if epoch.start >= epoch.end:
            raise ValueError(
                f"trust epoch {index}: empty interval ({epoch.start} >= {epoch.end})"
            )

        parsed.append(epoch)

    # Intervals may be unordered and may contain gaps, but must not
    # overlap. Since intervals are half-open, adjacent intervals (one's
    # `end` equal to the next's `start`) do not overlap.
    ordered = sorted(parsed, key=lambda epoch: (epoch.start, epoch.end))
    for previous, current in zip(ordered, ordered[1:]):
        if current.start < previous.end:
            raise ValueError(f"trust epochs must not overlap: {previous} and {current}")

    return tuple(parsed)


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
        self._trust_epochs: tuple[_TrustEpoch, ...] | None = None
        self._epoch_override = threading.local()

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

    @classmethod
    def from_trust_epochs(cls, epochs: Sequence[Mapping[str, Any]]) -> Verifier:
        """
        Return a `Verifier` instance that verifies against a sequence of
        trust epochs.

        `epochs` must be a non-empty list of objects, each with exactly
        three members:

        * `start` and `end`: the epoch's half-open time interval, as UTC
          Unix timestamps in whole seconds (`start` inclusive, `end`
          exclusive);
        * `root`: a Sigstore `TrustedRoot` JSON object that is
          authoritative for the interval.

        Intervals may be unordered and may contain gaps, but must not
        overlap or be empty. The configuration is copied, so later changes
        to `epochs` (or its nested objects) do not affect the verifier.

        Under the resulting verifier, a bundle verifies if and only if
        exactly one epoch accepts it: the bundle's certificate chain, SCT,
        Rekor entry, and signed timestamps must all verify against that
        epoch's root, and every trusted time established under that root
        (verified TSA timestamps, plus the Rekor integrated time when it is
        bound by a verified inclusion promise) must fall within the epoch's
        interval. The bare log time field and the current clock are not
        sources of trusted time.

        Raises `ValueError` if `epochs` does not conform to the format
        above.
        """
        trust_epochs = _validate_trust_epochs(epochs)
        return cls._from_validated_trust_epochs(trust_epochs)

    @classmethod
    def _from_validated_trust_epochs(
        cls, trust_epochs: tuple[_TrustEpoch, ...]
    ) -> Verifier:
        """
        Create a `Verifier` from already-validated trust epochs.

        @api private
        """
        verifier = cls.__new__(cls)
        verifier._rekor = RekorClient.production()
        # The base trusted root is unused in epoch mode: every verification
        # selects an epoch and uses that epoch's root. We still point it at
        # the first epoch's root so that the attribute is always set.
        verifier._trusted_root = trust_epochs[0].trusted_root
        verifier._fulcio_certificate_chain = trust_epochs[0]._fulcio_certificate_chain
        verifier._trust_epochs = trust_epochs
        verifier._epoch_override = threading.local()
        return verifier

    def replace_trust_epochs(self, epochs: Sequence[Mapping[str, Any]]) -> None:
        """
        Atomically replace this verifier's trust epochs.

        `epochs` has the same format as for `Verifier.from_trust_epochs`;
        the new configuration is copied, so later caller-side mutations do
        not affect the verifier.

        The new configuration is fully validated before it is installed: if
        `epochs` is invalid, `ValueError` is raised and the verifier's
        existing configuration is left unchanged. Verification calls that
        begin before the replacement takes effect continue to use the
        previous configuration; calls that begin afterwards use the new
        one.
        """
        self._trust_epochs = _validate_trust_epochs(epochs)

    def _current_epochs(self) -> tuple[_TrustEpoch, ...] | None:
        """
        Return the trust epoch configuration for the current verification
        call.

        This is the snapshot captured by an in-flight `verify_quorum` call
        on the current thread, if any, and the verifier's current
        configuration otherwise.
        """
        override = getattr(self._epoch_override, "value", _NO_EPOCH_OVERRIDE)
        if override is not _NO_EPOCH_OVERRIDE:
            return cast("tuple[_TrustEpoch, ...] | None", override)
        return self._trust_epochs

    def _verify_signed_timestamp(
        self,
        trusted_root: TrustedRoot,
        timestamp_response: TimeStampResponse,
        signature: bytes,
    ) -> TimestampVerificationResult | None:
        """
        Verify a Signed Timestamp using the TSA provided by the given
        trusted root.
        """
        cert_authorities = trusted_root.get_timestamp_authorities()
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
        self, trusted_root: TrustedRoot, bundle: Bundle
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
                verified_timestamp := self._verify_signed_timestamp(
                    trusted_root, tsr, signature_hash
                )
            )
        ]

        return verified_timestamps

    def _establish_time(
        self, trusted_root: TrustedRoot, bundle: Bundle
    ) -> list[TimestampVerificationResult]:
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
            if not trusted_root.get_timestamp_authorities():
                msg = (
                    "no Timestamp Authorities have been provided to validate this "
                    "bundle but it contains a signed timestamp"
                )
                raise VerificationError(msg)

            timestamp_from_tsa = self._verify_timestamp_authority(trusted_root, bundle)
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
        self,
        fulcio_certificate_chain: list[X509],
        certificate: X509,
        timestamp_result: TimestampVerificationResult,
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
        for parent_cert_ossl in fulcio_certificate_chain:
            store.add_cert(parent_cert_ossl)

        store.set_time(timestamp_result.time)

        store_ctx = X509StoreContext(store, certificate)

        try:
            # get_verified_chain returns the full chain including the end-entity certificate
            # and chain should contain only CA certificates
            return store_ctx.get_verified_chain()[1:]
        except X509StoreContextError as e:
            raise VerificationError(f"failed to build chain: {e}")

    def _check_signing_cert_profile(self, cert: Certificate) -> None:
        """
        Verify the signing certificate against the Sigstore X.509 profile.

        Raises `VerificationError` on failure.
        """
        usage_ext = cert.extensions.get_extension_for_class(KeyUsage)
        if not usage_ext.value.digital_signature:
            raise VerificationError("Key usage is not of type `digital signature`")

        extended_usage_ext = cert.extensions.get_extension_for_class(ExtendedKeyUsage)
        if ExtendedKeyUsageOID.CODE_SIGNING not in extended_usage_ext.value:
            raise VerificationError("Extended usage does not contain `code signing`")

    def _verify_common_signing_cert(
        self,
        bundle: Bundle,
        policy: VerificationPolicy,
        epochs: tuple[_TrustEpoch, ...] | None,
    ) -> None:
        """
        Performs the signing certificate verification steps that are shared between
        `verify_dsse` and `verify_artifact`.

        `epochs` is the trust epoch configuration captured at the start of
        the calling verification, or `None` if the verifier is not
        configured with trust epochs.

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

        if epochs is not None:
            self._verify_common_signing_cert_with_epochs(bundle, policy, epochs)
            return

        cert = bundle.signing_certificate

        # (0): Establishing a Time for the Signature
        # First, establish a time for the signature. This timestamp is required to
        # validate the certificate chain, so this step comes first.
        # While this step is optional and only performed if timestamp data has been
        # provided within the bundle, providing a signed timestamp without a TSA to
        # verify it result in a VerificationError.
        verified_timestamps = self._establish_time(self._trusted_root, bundle)
        if not verified_timestamps:
            raise VerificationError("not enough sources of verified time")

        # (1): verify that the signing certificate is signed by the root
        #      certificate and that the signing certificate was valid at the
        #      time of signing.
        cert_ossl = X509.from_cryptography(cert)
        chain: list[X509] = []
        for vts in verified_timestamps:
            chain = self._verify_chain_at_time(
                self._fulcio_certificate_chain, cert_ossl, vts
            )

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
        self._check_signing_cert_profile(cert)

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

    def _verify_common_signing_cert_with_epochs(
        self,
        bundle: Bundle,
        policy: VerificationPolicy,
        epochs: tuple[_TrustEpoch, ...],
    ) -> None:
        """
        The trust epoch variant of `_verify_common_signing_cert`.

        The bundle must be accepted by exactly one of `epochs`; the
        certificate policy is applied only after that single epoch has been
        selected, and at most once.

        Raises `VerificationError` on all failures.
        """
        matching = [epoch for epoch in epochs if self._epoch_accepts(bundle, epoch)]
        if not matching:
            raise VerificationError("bundle is not covered by any trust epoch")
        if len(matching) > 1:
            raise VerificationError(
                f"bundle is covered by multiple trust epochs ({len(matching)})"
            )

        # (3): verify the signing certificate against the Sigstore X.509
        #      profile and the given `VerificationPolicy`. This happens
        #      exactly once, after the bundle's epoch has been selected.
        cert = bundle.signing_certificate
        self._check_signing_cert_profile(cert)

        policy.verify(cert)

        _logger.debug("Successfully verified signing certificate validity...")

    def _epoch_accepts(self, bundle: Bundle, epoch: _TrustEpoch) -> bool:
        """
        Return `True` if `bundle` verifies under `epoch`'s trusted root and
        every trusted time established under that root falls within
        `epoch`'s interval.

        This performs the trust-dependent subset of verification (steps
        (0) through (6) of `_verify_common_signing_cert`, minus the
        certificate policy): certificate chain building, SCT verification,
        Rekor log entry verification, and signed timestamp verification,
        all against `epoch`'s root.
        """
        entry = bundle.log_entry
        try:
            # (4)+(5), first: the Rekor integrated time only counts as a
            # trusted time if the inclusion promise that binds it verifies
            # against this epoch's Rekor keys. The bare log time field (and
            # the current clock) are not sources of trusted time.
            entry._verify(epoch.trusted_root.rekor_keyring(KeyringPurpose.VERIFY))

            # (0): establish trusted times under this epoch's root.
            verified_timestamps = self._establish_time(epoch.trusted_root, bundle)
            if not verified_timestamps:
                raise VerificationError("not enough sources of verified time")

            # There must be at least one trusted time, and every trusted
            # time must fall within the epoch's interval.
            for vts in verified_timestamps:
                if not epoch._contains(vts.time):
                    raise VerificationError(
                        f"verified time {vts.time} is outside of trust epoch {epoch}"
                    )

            # (1): the certificate chain must be valid at every trusted
            #      time.
            cert_ossl = X509.from_cryptography(bundle.signing_certificate)
            chain: list[X509] = []
            for vts in verified_timestamps:
                chain = self._verify_chain_at_time(
                    epoch._fulcio_certificate_chain, cert_ossl, vts
                )

            # (2): verify the signing certificate's SCT against this
            #      epoch's CT log keys.
            verify_sct(
                bundle.signing_certificate,
                [parent_cert.to_cryptography() for parent_cert in chain],
                epoch.trusted_root.ct_keyring(KeyringPurpose.VERIFY),
            )

            # (6): verify that the log entry was integrated circa the
            #      signing certificate's validity period.
            integrated_time = datetime.fromtimestamp(
                entry.integrated_time, tz=timezone.utc
            )
            if not (
                bundle.signing_certificate.not_valid_before_utc
                <= integrated_time
                <= bundle.signing_certificate.not_valid_after_utc
            ):
                raise VerificationError(
                    "invalid signing cert: expired at time of Rekor entry"
                )
        except Error as exc:
            _logger.debug(f"bundle not accepted by trust epoch {epoch}: {exc}")
            return False

        return True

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

        When the verifier is configured with trust epochs (see
        `Verifier.from_trust_epochs`), the bundle must be accepted by
        exactly one epoch, and `policy` is applied only after that epoch
        has been selected.
        """
        return self._verify_dsse_with_epochs(
            bundle, policy, epochs=self._current_epochs()
        )

    def _verify_dsse_with_epochs(
        self,
        bundle: Bundle,
        policy: VerificationPolicy,
        epochs: tuple[_TrustEpoch, ...] | None,
    ) -> tuple[str, bytes]:
        """
        `verify_dsse` against an explicit trust configuration snapshot.

        @api private
        """

        # (1) through (6) are performed by `_verify_common_signing_cert`.
        self._verify_common_signing_cert(bundle, policy, epochs)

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

        When the verifier is configured with trust epochs (see
        `Verifier.from_trust_epochs`), the bundle must be accepted by
        exactly one epoch, and `policy` is applied only after that epoch
        has been selected.

        On failure, this method raises `VerificationError`.
        """
        self._verify_artifact_with_epochs(
            input_, bundle, policy, epochs=self._current_epochs()
        )

    def _verify_artifact_with_epochs(
        self,
        input_: bytes | Hashed,
        bundle: Bundle,
        policy: VerificationPolicy,
        epochs: tuple[_TrustEpoch, ...] | None,
    ) -> None:
        """
        `verify_artifact` against an explicit trust configuration snapshot.

        @api private
        """

        # (1) through (6) are performed by `_verify_common_signing_cert`.
        self._verify_common_signing_cert(bundle, policy, epochs)

        # (7) and (8) are performed by `_verify_artifact_contents`.
        self._verify_artifact_contents(input_, bundle)

    def verify_quorum(
        self,
        input_: bytes | Hashed,
        bundles: Sequence[Bundle],
        roles: Mapping[str, Sequence[Sequence[str]]],
    ) -> dict[str, tuple[str, str]]:
        """
        Verify a quorum of signatures over a single input.

        `input_` is the input to verify, either as a buffer of contents or as
        a prehashed `Hashed` object, exactly as accepted by `verify_artifact`.

        `bundles` is a sequence of Sigstore `Bundle`s. Both artifact
        (hashedrekord) and DSSE bundles are accepted, and may be mixed freely.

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

        When the verifier is configured with trust epochs (see
        `Verifier.from_trust_epochs`), the entire call uses the single
        configuration version in effect at its start; individual bundles
        may be accepted by different epochs within that configuration, and
        a bundle accepted by no epoch (or by several) is treated as a
        verification failure.

        `ValueError` is raised if `roles` does not conform to the policy
        format described above.
        """
        validated_roles = _validate_quorum_roles(cast(Mapping[object, object], roles))

        hashed_input = sha256_digest(input_)

        # Capture the trust configuration once: the entire quorum call uses
        # this single version, even if the configuration is concurrently
        # replaced mid-call. Individual bundles may still be accepted by
        # different epochs within that configuration.
        previous = getattr(self._epoch_override, "value", _NO_EPOCH_OVERRIDE)
        self._epoch_override.value = self._trust_epochs
        try:
            # Verify each bundle independently, collecting the distinct
            # `(issuer, SAN)` identities of the signers whose bundles verify
            # against `input_`. Bundles that fail verification don't participate.
            signers: list[tuple[str, str]] = []
            seen: set[tuple[str, str]] = set()
            for bundle in bundles:
                try:
                    self._verify_bundle_against_input(hashed_input, bundle)
                except (Error, ValueError) as exc:
                    # Bundles that fail verification (including malformed log
                    # entry bodies) don't participate in the quorum.
                    _logger.debug(
                        f"quorum: ignoring bundle that failed verification: {exc}"
                    )
                    continue

                identity = _certificate_single_identity(bundle.signing_certificate)
                if identity is None:
                    _logger.debug(
                        "quorum: ignoring bundle whose certificate has no unambiguous "
                        "signing identity"
                    )
                    continue

                # NOTE: `identity` is `(issuer, SAN)`, so re-issuance or
                # re-submission of the same signer does not increase the count.
                if identity not in seen:
                    seen.add(identity)
                    signers.append(identity)
        finally:
            if previous is _NO_EPOCH_OVERRIDE:
                del self._epoch_override.value
            else:
                self._epoch_override.value = previous

        assignment = _assign_quorum_roles(validated_roles, signers)
        if assignment is None:
            raise VerificationError(
                "quorum not met: no complete assignment of roles to verified signers"
            )

        return assignment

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
