"""Unit tests for how pyIOSXR handles replies that contain both data and errors."""

import logging
from unittest.mock import Mock

import pytest
from lxml import etree as ET

from napalm.iosxr.iosxr import IOSXRDriver
from napalm.pyIOSXR import IOSXR
from napalm.pyIOSXR.exceptions import XMLCLIError

MEMORY_RPC = "<Get><AdminOperational><MemorySummary></MemorySummary></AdminOperational></Get>"

HEADER = '<?xml version="1.0" encoding="UTF-8"?><Response MajorVersion="1" MinorVersion="0">'

# IOS-XR 6.5.3 and 6.6.2 return valid <Summary> data, but flag the <Detail> node
PARTIAL_REPLY = (
    HEADER + "<Get><AdminOperational><MemorySummary><Node>"
    "<Naming><NodeName><Rack>0</Rack><Slot>RSP0</Slot><Instance>CPU0</Instance></NodeName></Naming>"
    "<Summary><SystemRAMMemory>8388608</SystemRAMMemory>"
    "<FreeApplicationMemory>4194304</FreeApplicationMemory></Summary>"
    "<Detail ErrorCode=\"0x4368c400\" ErrorMsg=\"'XMLMDA' detected the 'warning' condition "
    "'The application which provides this data has specified an incorrect datatype for the "
    "data'\"/>"
    "</Node></MemorySummary></AdminOperational></Get>"
    '<ResultSummary ErrorCount="1"/></Response>'
)

# Nothing usable came back, only an error
FAILED_REPLY = (
    HEADER + '<Get><AdminOperational ErrorCode="0x4368c400" ErrorMsg="no such data"/></Get>'
    '<ResultSummary ErrorCount="1"/></Response>'
)

CLI_ERROR_REPLY = (
    HEADER + '<CLI><Exec ErrorCode="0x1" ErrorMsg="command failed">partial output</Exec></CLI>'
    '<ResultSummary ErrorCount="1"/></Response>'
)


@pytest.fixture
def make_device():
    def _make_device(reply):
        device = IOSXR("router.example.org", "user", "password")
        device._send_command = Mock(return_value=reply)
        device.is_alive = Mock(return_value=True)
        return device

    return _make_device


def test_when_reply_has_errors_then_execute_rpc_should_raise_by_default(make_device):
    device = make_device(PARTIAL_REPLY)
    with pytest.raises(XMLCLIError):
        device._execute_rpc(MEMORY_RPC)


def test_when_partial_errors_are_ignored_then_execute_rpc_should_return_the_data(make_device):
    device = make_device(PARTIAL_REPLY)
    root = device._execute_rpc(MEMORY_RPC, ignore_partial_errors=True)
    assert root.findtext(".//Summary/SystemRAMMemory") == "8388608"
    assert root.findtext(".//Summary/FreeApplicationMemory") == "4194304"


def test_when_partial_errors_are_ignored_then_the_error_should_be_logged(make_device, caplog):
    device = make_device(PARTIAL_REPLY)
    with caplog.at_level(logging.WARNING):
        device._execute_rpc(MEMORY_RPC, ignore_partial_errors=True)
    assert "incorrect datatype" in caplog.text


def test_when_reply_has_no_data_then_ignoring_partial_errors_should_still_raise(make_device):
    device = make_device(FAILED_REPLY)
    with pytest.raises(XMLCLIError):
        device._execute_rpc(MEMORY_RPC, ignore_partial_errors=True)


def test_when_cli_reply_has_errors_then_ignoring_partial_errors_should_still_raise(make_device):
    device = make_device(CLI_ERROR_REPLY)
    with pytest.raises(XMLCLIError):
        device._execute_rpc("<CLI><Exec>show version</Exec></CLI>", ignore_partial_errors=True)


def test_make_rpc_call_should_pass_the_flag_on_to_execute_rpc(make_device):
    device = make_device(PARTIAL_REPLY)
    result = device.make_rpc_call(MEMORY_RPC, ignore_partial_errors=True)
    assert ET.fromstring(result).findtext(".//Summary/SystemRAMMemory") == "8388608"


def test_make_rpc_call_should_raise_on_partial_errors_by_default(make_device):
    device = make_device(PARTIAL_REPLY)
    with pytest.raises(XMLCLIError):
        device.make_rpc_call(MEMORY_RPC)


INVENTORY_REPLY = (
    HEADER + "<Get><AdminOperational><PlatformInventory><Slot>"
    "<Naming><Name>RSP0</Name></Naming>"
    "<CardTable><Card><Attributes><FRUInfo>"
    "<ModuleAdministrativeState>ADMIN_UP</ModuleAdministrativeState>"
    "</FRUInfo></Attributes></Card></CardTable>"
    "</Slot></PlatformInventory></AdminOperational></Get>"
    '<ResultSummary ErrorCount="0"/></Response>'
)
EMPTY_REPLY = HEADER + '<Get/><ResultSummary ErrorCount="0"/></Response>'


def make_environment_driver(make_device, memory_reply):
    driver = IOSXRDriver("router.example.org", "user", "password")
    driver.get_facts = Mock(return_value={"model": "ASR9K", "os_version": "6.6.2"})
    driver.device = make_device(memory_reply)
    driver.device._send_command.side_effect = [
        INVENTORY_REPLY,
        memory_reply,
        EMPTY_REPLY,
        EMPTY_REPLY,
    ]
    return driver


@pytest.mark.parametrize(
    "memory_reply",
    [
        PARTIAL_REPLY.replace("<SystemRAMMemory>8388608</SystemRAMMemory>", ""),
        PARTIAL_REPLY.replace("<FreeApplicationMemory>4194304</FreeApplicationMemory>", ""),
        PARTIAL_REPLY.replace(
            "<Summary><SystemRAMMemory>8388608</SystemRAMMemory>"
            "<FreeApplicationMemory>4194304</FreeApplicationMemory></Summary>",
            '<Summary ErrorMsg="summary failed" ErrorCode="0x1"/>',
        ),
        PARTIAL_REPLY.replace("<Slot>RSP0</Slot>", "<Slot>RSP1</Slot>"),
        PARTIAL_REPLY.replace("<FreeApplicationMemory>4194304", "<FreeApplicationMemory>bad"),
    ],
)
def test_get_environment_rejects_partial_reply_without_required_memory_data(
    make_device, memory_reply
):
    driver = make_environment_driver(make_device, memory_reply)
    with pytest.raises(XMLCLIError, match="Partial memory reply lacks valid memory values"):
        driver.get_environment()


@pytest.mark.parametrize("free_ram", [4194304, 0])
def test_get_environment_accepts_partial_reply_with_valid_memory_data(make_device, free_ram):
    memory_reply = PARTIAL_REPLY.replace(
        "<FreeApplicationMemory>4194304",
        f"<FreeApplicationMemory>{free_ram}",
    )
    driver = make_environment_driver(make_device, memory_reply)
    assert driver.get_environment()["memory"] == {
        "available_ram": 8388608,
        "used_ram": 8388608 - free_ram,
    }
