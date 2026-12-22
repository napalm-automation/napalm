# Copyright 2026 NAPALM. All rights reserved.
#
# The contents of this file are licensed under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with the
# License. You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations under
# the License.

"""Regression tests for JunOSDriver initialization."""

import unittest
from unittest.mock import patch

from napalm.junos.junos import JunOSDriver


class TestJunOSDriverInitialization(unittest.TestCase):
    @patch("napalm.junos.junos.Device")
    def test_brackets_ipv6_literal_hostname(self, device):
        JunOSDriver("2001:db8:6:20::54", "admin", "secret")

        self.assertEqual(device.call_args.args[0], "[2001:db8:6:20::54]")
