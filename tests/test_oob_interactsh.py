#!/usr/bin/env python
# encoding: UTF-8

"""
This file is part of Commix Project (https://commixproject.com).
Copyright (c) 2014-2026 Anastasios Stasinopoulos (@ancst).

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

For more see the file 'readme/COPYING' for copying permission.
"""

import base64
import binascii
import json
import unittest

from tests import _testutils
from src.core.oob import crypto
from src.core.oob import interactsh

class AnInteractshServersEncryptionIsReadBack(unittest.TestCase):
  """
  The client's own RSA and AES code, against values an independent implementation (OpenSSL) produced
  the way an interactsh server does: AES-256-CTR with the IV in front, the key wrapped with RSA-OAEP
  (SHA-256, empty label), and the client's key sent as a SubjectPublicKeyInfo.
  """
  N = int(
    "ad008b324b0feb57e527e1baf3bec314413ba1376e7d5ed8baaeb1374ccaf3ff3e50dd4889d42951388fe9058a2129e6"
    "945bdb5ba9bfbab24c8a5db51a77787f69b133aae8c14df878ba4a6d70fd109e8d403e4b100a70015b5bc343624d272d"
    "db2caf934e35a333ea17ae56e1a1a6ebb439b2b50d65abb9da6f3af956c45b1eb74ab9d7009509812df5c96fd076dac0"
    "efbc5059c56e91e9029d14f3daadaa64e89228ecf22df1b34d43384e784204821365072e082cf4fd54ec7d79aed9a6bf"
    "77663b7eda3e0abe55e3e488b978ee73384b80c09c0c0a44ecc8ccb8a1348ff046db33c71ace7b967a8db42b111f2b6f"
    "2a1b5d9c74daa1ca45cc2aa42eff5983", 16)
  E = 65537
  D = int(
    "1dd758ab51b04ac78c030f98486010d547154a8f3db3496f77f01728734a14c163d5ddfd9baca97dd594593cf7e11591"
    "ace895535fd9ef11bf4b24b3ceff699d0cb5a0b46bd6a024ea6a33d961e27d01e45a7f04429d924961a157f2a11baed4"
    "e597f5272317f47149815134b251c871a2d24b0598ec7f2d1d450f769fe559d40f36e96849a62c2f1432b59a4daca6c6"
    "c534f320b93f6ac2e803f40b805a746c140eb0e5c63609825d03092fc99ae7b9dd81765abffbc758b14e71f16a4012e3"
    "cba24cbd0bbb8cc6c0249eb5dd335f62f6913292237e45e801f3694b0347ffc1826e978871125fec07122952dd8b69d2"
    "6e8e383b773520cb7445b6be03276665", 16)
  WRAPPED_KEY = (
    "S0oErjxA60SA44dSLaVrItMJT1ISvoE6Dvr3Qs0H962Rf6m03drethwOfRlOF79ogTmrAAPgZ4GUeDEfEZaU9d8473nIsFBj"
    "45+gYNKDC2VgAtZ0N6t8TRJCbTbrn4jrRvjgNC/+8yvB783DWg6yEKEEuzzsA1yjQtrDkhm6jakNoBd3RJmVKfKt+XeCIiKh"
    "omON8dJYhpxkQnJ1e8kcToQoCW2nP6OVbOUgRt1WzfKkpndxYfCWKOQiI7+ZPBO7kZ/0mkvfHt4VXUnaLR7MVjx2TKjWY7oS"
    "w0CRnQIKrbUwBvnFrdbC/SRb6XWPp/yzkzR46uyukxqhDz5gyjB8AQ==")
  KEY = "b62814bf7ee630952db05b132404978a3c80e69e27b134aef4b7851db5cfd84e"
  INTERACTION = (
    "ZQbVl+Tps+VoVb1JTwNMj3H+FpzT+N5+ZxCZPqJcwMHWflgV1kDeH8uAM/vjDDbzlGuSLVInW60kouGhk+jx/3CQOFt/ggiv"
    "f+qIEn6rFdJQ1O3JE6QvCrehxbSwtoYmZS5gj/AQjfNicPOhrkVNZlywKx0np4ij7+slFT1B4UQ5RRsnl/Nh+g+8iLt+28lJ"
    "lkJD1rcvfYjhP2PNSTgRIvPLv16+8S36uoJhGxc75dSq1lVGO8a6AxMDGnn4Mv4TxUx3RxV8")
  INTERACTION_TEXT = "{\"protocol\": \"dns\", \"unique-id\": \"c0ffee1234567890abcdtok1\", \"full-id\": \"c0ffee1234567890abcdtok1\", \"q-type\": \"A\", \"remote-address\": \"127.0.0.1\", \"timestamp\": \"2026-12-15T00:00:00Z\"}"
  PUBLIC_KEY_DER = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArQCLMksP61flJ+G6877DFEE7oTdufV7Yuq6xN0zK8/8+UN1IidQp"
    "UTiP6QWKISnmlFvbW6m/urJMil21Gnd4f2mxM6rowU34eLpKbXD9EJ6NQD5LEApwAVtbw0NiTSct2yyvk041ozPqF65W4aGm"
    "67Q5srUNZau52m86+VbEWx63SrnXAJUJgS31yW/QdtrA77xQWcVukekCnRTz2q2qZOiSKOzyLfGzTUM4TnhCBIITZQcuCCz0"
    "/VTsfXmu2aa/d2Y7fto+Cr5V4+SIuXjuczhLgMCcDApE7MjMuKE0j/BG2zPHGs57lnqNtCsRHytvKhtdnHTaocpFzCqkLv9Z"
    "gwIDAQAB")

  def test_the_wrapped_key_is_unwrapped(self):
    key = crypto.rsa_oaep_decrypt(base64.b64decode(self.WRAPPED_KEY), self.N, self.D)
    self.assertEqual(self.KEY, binascii.hexlify(key).decode())

  def test_an_interaction_is_decrypted(self):
    key = crypto.rsa_oaep_decrypt(base64.b64decode(self.WRAPPED_KEY), self.N, self.D)
    self.assertEqual(self.INTERACTION_TEXT, crypto.aes_ctr_decrypt(key, base64.b64decode(self.INTERACTION)).decode())

  def test_the_public_key_is_sent_as_a_subject_public_key_info(self):
    pem = base64.b64decode(crypto.public_key_pem_b64(self.N, self.E)).decode()
    self.assertEqual(self.PUBLIC_KEY_DER, "".join(_ for _ in pem.splitlines() if not _.startswith("-----")))
    # Labelled as the server project's own client labels it.
    self.assertEqual("-----BEGIN RSA PUBLIC KEY-----", pem.splitlines()[0])

  def test_a_poll_is_read_into_an_interaction(self):
    client = interactsh.Interactsh()
    client._n, client._e, client._d = self.N, self.E, self.D
    client._call = lambda path, payload=None: {"data": [self.INTERACTION], "aes_key": self.WRAPPED_KEY, "extra": None}
    found = client._fetch()
    self.assertEqual(1, len(found))
    self.assertEqual(("dns", json.loads(self.INTERACTION_TEXT)["full-id"]), (found[0].protocol, found[0].identifier))

if __name__ == "__main__":
  unittest.main()
