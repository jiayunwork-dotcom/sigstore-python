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
Tests for trust epoch verification (`Verifier.from_trust_epochs` and
`Verifier.replace_trust_epochs`).
"""

from __future__ import annotations

import json

import pytest

from sigstore._internal.trust import CertificateAuthority
from sigstore.errors import VerificationError
from sigstore.models import Bundle
from sigstore.verify import Verifier
from sigstore.verify.verifier import _validate_trust_epochs

# The integrated time of `bundle.txt.sigstore`'s Rekor entry.
BUNDLE_TIME = 1682468469

# The integrated time of `tsa/bundle.txt.sigstore`'s Rekor entry; its one
# verifiable RFC3161 timestamp has the same gen time.
TSA_BUNDLE_TIME = 1730370219


@pytest.fixture
def root_dict() -> dict:
    """
    The staging trusted root, as a TrustedRoot JSON object.
    """
    verifier = Verifier.staging(offline=True)
    return json.loads(verifier._trusted_root._inner.to_json())


@pytest.fixture
def root_dict_with_tsa(asset, root_dict) -> dict:
    """
    The staging trusted root, extended with the test Timestamp Authority.
    """
    authority = CertificateAuthority.from_json(asset("tsa/ca.json").as_posix())
    root_dict["timestampAuthorities"] = [json.loads(authority._inner.to_json())]
    return root_dict


@pytest.fixture
def epoch(root_dict) -> list:
    """
    A single-epoch configuration covering `bundle.txt.sigstore`.
    """
    return [{"start": BUNDLE_TIME - 100, "end": BUNDLE_TIME + 100, "root": root_dict}]


def _bundle(asset, name: str) -> Bundle:
    return Bundle.from_json(asset(name).read_bytes())


class TestValidateTrustEpochs:
    def test_valid_single(self, epoch):
        validated = _validate_trust_epochs(epoch)
        assert len(validated) == 1
        assert validated[0].start == BUNDLE_TIME - 100
        assert validated[0].end == BUNDLE_TIME + 100

    def test_valid_unordered_with_gaps(self, root_dict):
        validated = _validate_trust_epochs(
            [
                {"start": 300, "end": 400, "root": root_dict},
                {"start": 100, "end": 200, "root": root_dict},
            ]
        )
        assert [e.start for e in validated] == [300, 100]

    def test_valid_adjacent(self, root_dict):
        # Half-open intervals may touch: one's `end` is the next's `start`.
        validated = _validate_trust_epochs(
            [
                {"start": 100, "end": 200, "root": root_dict},
                {"start": 200, "end": 300, "root": root_dict},
            ]
        )
        assert len(validated) == 2

    @pytest.mark.parametrize(
        "epochs",
        [
            pytest.param([], id="empty"),
            pytest.param("not-a-list", id="string"),
            pytest.param(b"bytes", id="bytes"),
            pytest.param(123, id="int"),
            pytest.param(None, id="none"),
            pytest.param({"start": 1, "end": 2, "root": {}}, id="dict-not-list"),
            pytest.param([None], id="none-item"),
            pytest.param([[]], id="list-item"),
            pytest.param([{"end": 2, "root": {}}], id="missing-start"),
            pytest.param([{"start": 1, "root": {}}], id="missing-end"),
            pytest.param([{"start": 1, "end": 2}], id="missing-root"),
            pytest.param(
                [{"start": 1, "end": 2, "root": {}, "comment": "x"}],
                id="extra-key",
            ),
        ],
    )
    def test_invalid_shape(self, epochs):
        with pytest.raises(ValueError):
            _validate_trust_epochs(epochs)

    @pytest.mark.parametrize(
        "start,end",
        [
            pytest.param(True, 100, id="bool-start"),
            pytest.param(0, False, id="bool-end"),
            pytest.param(1.5, 100, id="float-start"),
            pytest.param(0, 2.0, id="float-end"),
            pytest.param("0", 100, id="str-start"),
            pytest.param(0, "100", id="str-end"),
            pytest.param(None, 100, id="none-start"),
            pytest.param(0, None, id="none-end"),
        ],
    )
    def test_invalid_time_endpoints(self, root_dict, start, end):
        with pytest.raises(ValueError):
            _validate_trust_epochs([{"start": start, "end": end, "root": root_dict}])

    @pytest.mark.parametrize(
        "start,end",
        [
            pytest.param(100, 100, id="equal"),
            pytest.param(200, 100, id="inverted"),
        ],
    )
    def test_empty_interval(self, root_dict, start, end):
        with pytest.raises(ValueError, match="empty interval"):
            _validate_trust_epochs([{"start": start, "end": end, "root": root_dict}])

    @pytest.mark.parametrize(
        "intervals",
        [
            pytest.param([(0, 100), (50, 150)], id="partial"),
            pytest.param([(0, 100), (25, 75)], id="nested"),
            pytest.param([(0, 100), (0, 100)], id="identical"),
            pytest.param([(50, 150), (0, 100)], id="unordered-overlap"),
            pytest.param([(0, 100), (200, 300), (75, 250)], id="sandwich"),
        ],
    )
    def test_overlapping_intervals(self, root_dict, intervals):
        epochs = [
            {"start": start, "end": end, "root": root_dict} for start, end in intervals
        ]
        with pytest.raises(ValueError, match="must not overlap"):
            _validate_trust_epochs(epochs)

    @pytest.mark.parametrize(
        "root",
        [
            pytest.param(None, id="none"),
            pytest.param(123, id="int"),
            pytest.param("root", id="string"),
            pytest.param([], id="list"),
            pytest.param({}, id="empty-object"),
            pytest.param({"mediaType": "unsupported"}, id="bad-media-type"),
            pytest.param({"mediaType": 123}, id="wrong-type-media-type"),
        ],
    )
    def test_invalid_root(self, root):
        with pytest.raises(ValueError):
            _validate_trust_epochs([{"start": 0, "end": 100, "root": root}])

    def test_returns_independent_copy(self, epoch, root_dict):
        validated = _validate_trust_epochs(epoch)

        # Mutating the caller's structures must not affect the validated
        # configuration.
        epoch[0]["start"] = 1
        epoch[0]["end"] = 2
        root_dict["tlogs"] = []
        epoch.clear()

        assert validated[0].start == BUNDLE_TIME - 100
        assert validated[0].end == BUNDLE_TIME + 100
        assert validated[0].trusted_root.rekor_keyring


class TestFromTrustEpochs:
    def test_invalid_raises_value_error(self):
        with pytest.raises(ValueError):
            Verifier.from_trust_epochs([])

    def test_construction(self, epoch):
        verifier = Verifier.from_trust_epochs(epoch)
        assert verifier._trust_epochs is not None
        assert len(verifier._trust_epochs) == 1

    def test_input_mutation_does_not_affect_verifier(
        self, asset, null_policy, epoch, root_dict
    ):
        verifier = Verifier.from_trust_epochs(epoch)

        # Mutate the caller's list and nested objects after construction.
        epoch[0]["start"] = 1
        epoch[0]["end"] = 2
        root_dict["tlogs"] = []
        epoch.clear()

        bundle = _bundle(asset, "bundle.txt.sigstore")
        verifier.verify_artifact(asset("bundle.txt").read_bytes(), bundle, null_policy)


class TestReplaceTrustEpochs:
    def test_replace_swaps_configuration(self, asset, null_policy, epoch, root_dict):
        verifier = Verifier.from_trust_epochs(epoch)
        bundle = _bundle(asset, "bundle.txt.sigstore")
        input_ = asset("bundle.txt").read_bytes()

        verifier.verify_artifact(input_, bundle, null_policy)

        # Replace with a configuration that does not cover the bundle.
        verifier.replace_trust_epochs([{"start": 1, "end": 2, "root": root_dict}])
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_artifact(input_, bundle, null_policy)

        # Replace back with a covering configuration.
        verifier.replace_trust_epochs(
            [
                {
                    "start": BUNDLE_TIME - 100,
                    "end": BUNDLE_TIME + 100,
                    "root": root_dict,
                }
            ]
        )
        verifier.verify_artifact(input_, bundle, null_policy)

    def test_failed_replace_keeps_old_configuration(
        self, asset, null_policy, epoch, root_dict
    ):
        verifier = Verifier.from_trust_epochs(epoch)

        with pytest.raises(ValueError):
            verifier.replace_trust_epochs(
                [{"start": True, "end": 2, "root": root_dict}]
            )

        # The previous configuration is still in effect.
        bundle = _bundle(asset, "bundle.txt.sigstore")
        verifier.verify_artifact(asset("bundle.txt").read_bytes(), bundle, null_policy)

    def test_replace_on_plain_verifier(self, asset, null_policy, epoch):
        verifier = Verifier.staging(offline=True)
        bundle = _bundle(asset, "bundle.txt.sigstore")
        input_ = asset("bundle.txt").read_bytes()

        verifier.verify_artifact(input_, bundle, null_policy)

        # Once epochs are installed, only they are consulted.
        verifier.replace_trust_epochs(
            [{"start": 1, "end": 2, "root": epoch[0]["root"]}]
        )
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_artifact(input_, bundle, null_policy)


class TestEpochVerification:
    def test_verify_artifact_covering_epoch(self, asset, null_policy, epoch):
        verifier = Verifier.from_trust_epochs(epoch)
        bundle = _bundle(asset, "bundle.txt.sigstore")
        verifier.verify_artifact(asset("bundle.txt").read_bytes(), bundle, null_policy)

    def test_verify_artifact_no_covering_epoch(self, asset, null_policy, root_dict):
        verifier = Verifier.from_trust_epochs(
            [
                {
                    "start": BUNDLE_TIME + 100,
                    "end": BUNDLE_TIME + 200,
                    "root": root_dict,
                }
            ]
        )
        bundle = _bundle(asset, "bundle.txt.sigstore")
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_artifact(
                asset("bundle.txt").read_bytes(), bundle, null_policy
            )

    def test_verify_artifact_one_of_two_epochs(self, asset, null_policy, root_dict):
        verifier = Verifier.from_trust_epochs(
            [
                {
                    "start": BUNDLE_TIME + 100,
                    "end": BUNDLE_TIME + 200,
                    "root": root_dict,
                },
                {
                    "start": BUNDLE_TIME - 100,
                    "end": BUNDLE_TIME + 100,
                    "root": root_dict,
                },
            ]
        )
        bundle = _bundle(asset, "bundle.txt.sigstore")
        verifier.verify_artifact(asset("bundle.txt").read_bytes(), bundle, null_policy)

    def test_verify_artifact_multiple_covering_epochs(
        self, asset, null_policy, root_dict, monkeypatch
    ):
        # Two epochs accepting the same bundle is an error, even though
        # non-overlapping intervals cannot both contain the same trusted
        # time: distinct roots may establish distinct trusted times.
        verifier = Verifier.from_trust_epochs(
            [
                {"start": 0, "end": 100, "root": root_dict},
                {"start": 100, "end": 200, "root": root_dict},
            ]
        )
        monkeypatch.setattr(
            Verifier, "_epoch_accepts", lambda self, bundle, epoch: True
        )

        bundle = _bundle(asset, "bundle.txt.sigstore")
        with pytest.raises(VerificationError, match="multiple trust epochs"):
            verifier.verify_artifact(
                asset("bundle.txt").read_bytes(), bundle, null_policy
            )

    def test_epoch_start_is_inclusive(self, asset, null_policy, root_dict):
        verifier = Verifier.from_trust_epochs(
            [{"start": BUNDLE_TIME, "end": BUNDLE_TIME + 1, "root": root_dict}]
        )
        bundle = _bundle(asset, "bundle.txt.sigstore")
        verifier.verify_artifact(asset("bundle.txt").read_bytes(), bundle, null_policy)

    def test_epoch_end_is_exclusive(self, asset, null_policy, root_dict):
        verifier = Verifier.from_trust_epochs(
            [{"start": BUNDLE_TIME - 1, "end": BUNDLE_TIME, "root": root_dict}]
        )
        bundle = _bundle(asset, "bundle.txt.sigstore")
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_artifact(
                asset("bundle.txt").read_bytes(), bundle, null_policy
            )

    def test_policy_called_exactly_once_after_selection(self, asset, epoch):
        calls = []

        class CountingPolicy:
            def verify(self, cert):
                calls.append(cert)

        verifier = Verifier.from_trust_epochs(epoch)
        bundle = _bundle(asset, "bundle.txt.sigstore")
        verifier.verify_artifact(
            asset("bundle.txt").read_bytes(), bundle, CountingPolicy()
        )
        assert len(calls) == 1

    def test_policy_not_called_without_epoch(self, asset, root_dict):
        calls = []

        class CountingPolicy:
            def verify(self, cert):
                calls.append(cert)

        verifier = Verifier.from_trust_epochs(
            [{"start": 1, "end": 2, "root": root_dict}]
        )
        bundle = _bundle(asset, "bundle.txt.sigstore")
        with pytest.raises(VerificationError):
            verifier.verify_artifact(
                asset("bundle.txt").read_bytes(), bundle, CountingPolicy()
            )
        assert calls == []

    def test_verify_dsse_uses_epochs(self, asset, null_policy, epoch, root_dict):
        bundle = _bundle(asset, "bundle.txt.sigstore")

        # With a covering epoch, the epoch path runs and DSSE verification
        # fails only because the bundle has no DSSE envelope.
        verifier = Verifier.from_trust_epochs(epoch)
        with pytest.raises(VerificationError, match="without a DSSE envelope"):
            verifier.verify_dsse(bundle, null_policy)

        # Without a covering epoch, epoch selection fails first.
        verifier = Verifier.from_trust_epochs(
            [{"start": 1, "end": 2, "root": root_dict}]
        )
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_dsse(bundle, null_policy)

    def test_tsa_bundle_with_tsa_root(self, asset, null_policy, root_dict_with_tsa):
        verifier = Verifier.from_trust_epochs(
            [
                {
                    "start": TSA_BUNDLE_TIME - 100,
                    "end": TSA_BUNDLE_TIME + 100,
                    "root": root_dict_with_tsa,
                }
            ]
        )
        bundle = _bundle(asset, "tsa/bundle.txt.sigstore")
        verifier.verify_artifact(
            asset("tsa/bundle.txt").read_bytes(), bundle, null_policy
        )

    def test_tsa_bundle_without_tsa_root(self, asset, null_policy, root_dict):
        # The bundle carries signed timestamps, but the epoch's root has no
        # usable Timestamp Authority for them.
        verifier = Verifier.from_trust_epochs(
            [
                {
                    "start": TSA_BUNDLE_TIME - 100,
                    "end": TSA_BUNDLE_TIME + 100,
                    "root": root_dict,
                }
            ]
        )
        bundle = _bundle(asset, "tsa/bundle.txt.sigstore")
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_artifact(
                asset("tsa/bundle.txt").read_bytes(), bundle, null_policy
            )

    def test_wrong_root_not_accepted(self, asset, null_policy):
        # An unrelated root (here: production's) must not accept a bundle
        # signed under staging, even with a covering interval.
        verifier_prod = Verifier.production(offline=True)
        prod_root = json.loads(verifier_prod._trusted_root._inner.to_json())
        verifier = Verifier.from_trust_epochs(
            [
                {
                    "start": BUNDLE_TIME - 100,
                    "end": BUNDLE_TIME + 100,
                    "root": prod_root,
                }
            ]
        )
        bundle = _bundle(asset, "bundle.txt.sigstore")
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_artifact(
                asset("bundle.txt").read_bytes(), bundle, null_policy
            )

    def test_in_flight_call_uses_starting_configuration(self, asset, epoch, root_dict):
        # A configuration replacement that happens after a verification
        # call has started does not affect that call.
        verifier = Verifier.from_trust_epochs(epoch)
        bundle = _bundle(asset, "bundle.txt.sigstore")

        class SwappingPolicy:
            def verify(self, cert):
                verifier.replace_trust_epochs(
                    [{"start": 1, "end": 2, "root": root_dict}]
                )

        verifier.verify_artifact(
            asset("bundle.txt").read_bytes(), bundle, SwappingPolicy()
        )

        # Subsequent calls use the new configuration.
        with pytest.raises(VerificationError, match="not covered by any trust epoch"):
            verifier.verify_artifact(
                asset("bundle.txt").read_bytes(), bundle, SwappingPolicy()
            )


class TestEpochQuorum:
    @staticmethod
    def _roles() -> dict:
        return {
            "build": [["https://github.com/login/oauth", "a@tny.town"]],
            "review": [
                [
                    "https://accounts.google.com",
                    "alexis.challande@trailofbits.com",
                ]
            ],
        }

    def test_quorum_accepts_bundles_from_different_epochs(
        self, asset, root_dict_with_tsa
    ):
        # One configuration, one call, two bundles accepted by different
        # epochs.
        verifier = Verifier.from_trust_epochs(
            [
                {
                    "start": BUNDLE_TIME - 100,
                    "end": BUNDLE_TIME + 100,
                    "root": root_dict_with_tsa,
                },
                {
                    "start": TSA_BUNDLE_TIME - 100,
                    "end": TSA_BUNDLE_TIME + 100,
                    "root": root_dict_with_tsa,
                },
            ]
        )
        bundles = [
            _bundle(asset, "bundle.txt.sigstore"),
            _bundle(asset, "tsa/bundle.txt.sigstore"),
        ]
        assignment = verifier.verify_quorum(
            asset("bundle.txt").read_bytes(), bundles, self._roles()
        )
        assert assignment["build"] == ("https://github.com/login/oauth", "a@tny.town")

    def test_quorum_bundle_without_epoch_is_ignored(self, asset, root_dict):
        # The configuration covers only one of the two bundles; the other
        # is treated as a verification failure.
        verifier = Verifier.from_trust_epochs(
            [
                {
                    "start": BUNDLE_TIME - 100,
                    "end": BUNDLE_TIME + 100,
                    "root": root_dict,
                }
            ]
        )
        bundles = [
            _bundle(asset, "bundle.txt.sigstore"),
            _bundle(asset, "tsa/bundle.txt.sigstore"),
        ]
        with pytest.raises(VerificationError, match="quorum not met"):
            verifier.verify_quorum(
                asset("bundle.txt").read_bytes(), bundles, self._roles()
            )

    def test_quorum_uses_single_configuration_version(
        self, asset, root_dict, epoch, monkeypatch
    ):
        # Replacing the configuration mid-call (here, during the first
        # bundle's verification) does not change the version in use for
        # the rest of the call.
        verifier = Verifier.from_trust_epochs(epoch)
        bundle = _bundle(asset, "bundle.txt.sigstore")

        original = Verifier._verify_bundle_against_input
        swapped = False

        def swapping(self, hashed_input, bundle):
            nonlocal swapped
            if not swapped:
                swapped = True
                self.replace_trust_epochs([{"start": 1, "end": 2, "root": root_dict}])
            return original(self, hashed_input, bundle)

        monkeypatch.setattr(Verifier, "_verify_bundle_against_input", swapping)

        assignment = verifier.verify_quorum(
            asset("bundle.txt").read_bytes(),
            [bundle],
            {"build": [["https://github.com/login/oauth", "a@tny.town"]]},
        )
        assert assignment["build"] == ("https://github.com/login/oauth", "a@tny.town")
