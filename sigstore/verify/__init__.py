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
API for verifying artifact signatures.

Example:
```python
import base64
from pathlib import Path

from sigstore.models import Bundle
from sigstore.verify import Verifier
from sigstore.verify.policy import Identity

# The input to verify
input_ = Path("foo.txt").read_bytes()

# The bundle to verify with
bundle = Bundle.from_json(Path("foo.txt.sigstore.json").read_bytes())

verifier = Verifier.production()
result = verifier.verify(
    input_,
    bundle,
    Identity(
        identity="foo@bar.com",
        issuer="https://accounts.google.com",
    ),
)
print(result)
```

Quorum verification (distinct signers, one per named role) is available via
`Verifier.verify_quorum`:

```python
from sigstore.verify import Verifier

verifier = Verifier.production()
assignment = verifier.verify_quorum(
    input_,
    [build_bundle, review_bundle],
    {
        "build": [["https://token.actions.githubusercontent.com", "build@example.com"]],
        "review": [["https://accounts.google.com", "reviewer@example.com"]],
    },
)
print(assignment)  # {"build": (issuer, identity), "review": (issuer, identity)}
```

Verification against a rotating root of trust is available via
`Verifier.from_trust_epochs`, which takes a list of trust epochs (a
half-open time interval plus the Sigstore `TrustedRoot` JSON object that is
authoritative for it):

```python
from sigstore.verify import Verifier

verifier = Verifier.from_trust_epochs(
    [
        {"start": 1682467200, "end": 1719792000, "root": old_trusted_root},
        {"start": 1719792000, "end": 1751328000, "root": current_trusted_root},
    ]
)
verifier.verify_artifact(input_, bundle, policy)

# The epochs can later be swapped atomically; calls already in flight keep
# using the configuration they started with.
verifier.replace_trust_epochs(new_epochs)
```

A bundle verifies only when exactly one epoch accepts it: every trusted
time established under that epoch's root (verified TSA timestamps, and the
Rekor integrated time when bound by a verified inclusion promise) must fall
within the epoch's interval.
"""

from sigstore.verify import policy, verifier
from sigstore.verify.verifier import Verifier

__all__ = [
    "Verifier",
    "policy",
    "verifier",
]
