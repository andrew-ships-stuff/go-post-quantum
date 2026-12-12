# Test vector provenance

`rfc9180.json` and `hpke-pq.json` are verbatim copies of the test-vector
files shipped with the Go project's `crypto/hpke` package:

- https://github.com/golang/go/blob/master/src/crypto/hpke/testdata/rfc9180.json
- https://github.com/golang/go/blob/master/src/crypto/hpke/testdata/hpke-pq.json

The Go project is Copyright (c) 2009 The Go Authors. All rights reserved,
and is licensed under the BSD 3-Clause license reproduced below. The vectors
encode test data for RFC 9180 (HPKE base mode) and draft-ietf-hpke-pq
(post-quantum hybrid KEMs), published as part of those standardization
efforts.

`kat_test.go` uses them to verify this package's cipher-suite wiring — key
deserialization, decapsulation of the vectors' encapsulated keys, AEAD record
decryption in sequence order (with replay and cross-session rejection), and
exporter values — against the standard. The vectors' sender-side values
(which depend on a derandomized encapsulation exposed only through the Go
project's test-internal hooks) are covered instead by a full
encapsulate/decapsulate round-trip through this package's API with the
vectors' recipient keys.

---

BSD 3-Clause license (the Go project's):

Copyright (c) 2009 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
