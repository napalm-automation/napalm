"""Tests for commit_config."""

from unittest.mock import MagicMock, patch

import pytest

from napalm.base.exceptions import MergeConfigException
from napalm.ios.ios import IOSDriver


@pytest.fixture
def driver():
    """IOS driver with a merge candidate loaded and the device mocked out."""
    driver = IOSDriver("localhost", "user", "pass")
    driver.device = MagicMock()
    driver.device.save_config.return_value = ""
    with (
        patch.object(driver, "has_pending_commit", return_value=False),
        patch.object(driver, "_gen_rollback_cfg"),
        patch.object(driver, "_gen_full_path"),
        patch.object(driver, "_check_file_exists", return_value=True),
        patch.object(driver, "rollback"),
    ):
        yield driver


@pytest.mark.parametrize(
    "output",
    [
        "% Invalid input detected at '^' marker.",
        "Bad mask /29 for address 10.100.100.200",
    ],
)
def test_merge_error_is_rolled_back(driver, output):
    with patch.object(driver, "_commit_handler", return_value=output):
        with pytest.raises(MergeConfigException, match="Configuration merge failed"):
            driver.commit_config()
    driver.rollback.assert_called_once_with()
    driver.device.save_config.assert_not_called()


def test_merge_is_saved(driver):
    output = "152 bytes copied in 0.107 secs (1421 bytes/sec)"
    with patch.object(driver, "_commit_handler", return_value=output):
        driver.commit_config()
    driver.rollback.assert_not_called()
    driver.device.save_config.assert_called_once_with()
