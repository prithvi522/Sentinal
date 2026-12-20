"""Native Windows named-pipe transport for the Phase 4 helper.

The transport is not constructed or started by FastAPI. Its fixed local pipe
rejects remote clients, installs an explicit SID-only DACL, and impersonates
each client before the protocol dispatcher sees a request. This module has no
firewall or process-execution code.
"""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from typing import Protocol

from app.services.enforcement.phase4_helper import (
    _BROAD_OR_PRIVILEGED_SIDS,
    HelperMac,
    HelperProtocolError,
    HelperRequest,
    HelperResponse,
    MAX_REQUEST_BYTES,
    PHASE4_PROTOCOL_VERSION,
    Phase4HelperDispatcher,
    _SID_PATTERN,
)

PIPE_NAME = r"\\.\pipe\SentinelAI.Enforcement.v2"
ERROR_PIPE_CONNECTED = 535
ERROR_MORE_DATA = 234
PIPE_ACCESS_DUPLEX = 0x00000003
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_TYPE_MESSAGE = 0x00000004
PIPE_READMODE_MESSAGE = 0x00000002
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
TOKEN_QUERY = 0x0008
TOKEN_USER = 1
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IMPERSONATION = 0x00020000


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", wintypes.LPVOID), ("Attributes", wintypes.DWORD)]


class _TokenUser(ctypes.Structure):
    _fields_ = [("User", _SidAndAttributes)]


class NativeNamedPipeApi(Protocol):
    def serve_exchange(self, pipe_name: str, sddl: str, max_request_bytes: int, exchange) -> None: ...

    def client_exchange(self, pipe_name: str, request: bytes, max_response_bytes: int) -> bytes: ...


class WindowsNamedPipeServer:
    """One-request server endpoint; a dedicated Windows service may loop it."""

    def __init__(
        self,
        dispatcher: Phase4HelperDispatcher,
        *,
        caller_service_sid: str,
        helper_service_sid: str,
        native_api: NativeNamedPipeApi | None = None,
    ):
        if not _SID_PATTERN.fullmatch(caller_service_sid) or not _SID_PATTERN.fullmatch(helper_service_sid):
            raise ValueError("explicit caller and helper service SIDs are required")
        if (
            caller_service_sid.upper() in _BROAD_OR_PRIVILEGED_SIDS
            or helper_service_sid.upper() in _BROAD_OR_PRIVILEGED_SIDS
            or caller_service_sid == helper_service_sid
        ):
            raise ValueError("caller and helper must use separate, non-broad service identities")
        if caller_service_sid != dispatcher.allowed_caller_sid:
            raise ValueError("pipe ACL caller SID and dispatcher caller SID must match")
        self.dispatcher = dispatcher
        self.caller_service_sid = caller_service_sid
        self.helper_service_sid = helper_service_sid
        self.native_api = native_api or CtypesWindowsNamedPipeApi()

    @property
    def security_descriptor_sddl(self) -> str:
        # SYSTEM can administer the helper. Only the configured caller service
        # identity can connect; only the configured helper identity and SYSTEM
        # receive full access. No Users/Authenticated Users ACE is present.
        return (
            f"D:P(A;;GA;;;SY)(A;;GRGW;;;{self.caller_service_sid})"
            f"(A;;GA;;;{self.helper_service_sid})"
        )

    def serve_once(self) -> None:
        self.native_api.serve_exchange(
            PIPE_NAME,
            self.security_descriptor_sddl,
            MAX_REQUEST_BYTES,
            self._exchange,
        )

    def _exchange(self, raw_request: bytes, impersonated_caller_sid: str) -> bytes:
        return self.dispatcher.handle(raw_request, impersonated_caller_sid)


class CtypesWindowsNamedPipeApi:
    """Create one secured, local-only message pipe and serve a single request."""

    def __init__(self):
        if os.name != "nt":
            raise OSError("Windows named-pipe IPC is available only on Windows")
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._bind_api()

    def _bind_api(self) -> None:
        self.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.DWORD),
        ]
        self.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        self.advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
        self.advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL
        self.advapi32.OpenThreadToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.POINTER(wintypes.HANDLE)]
        self.advapi32.OpenThreadToken.restype = wintypes.BOOL
        self.advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        self.advapi32.GetTokenInformation.restype = wintypes.BOOL
        self.advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
        self.advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        self.advapi32.RevertToSelf.restype = wintypes.BOOL
        self.kernel32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_SecurityAttributes),
        ]
        self.kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
        self.kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
        self.kernel32.ConnectNamedPipe.restype = wintypes.BOOL
        self.kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
        self.kernel32.WaitNamedPipeW.restype = wintypes.BOOL
        self.kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        self.kernel32.CreateFileW.restype = wintypes.HANDLE
        self.kernel32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        self.kernel32.ReadFile.restype = wintypes.BOOL
        self.kernel32.WriteFile.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
        self.kernel32.WriteFile.restype = wintypes.BOOL
        self.kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        self.kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL
        self.kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        self.kernel32.LocalFree.restype = wintypes.HLOCAL
        self.kernel32.GetCurrentThread.restype = wintypes.HANDLE

    @staticmethod
    def _raise_last_error(message: str) -> None:
        raise OSError(ctypes.get_last_error(), message)

    def serve_exchange(self, pipe_name: str, sddl: str, max_request_bytes: int, exchange) -> None:
        if pipe_name != PIPE_NAME or max_request_bytes != MAX_REQUEST_BYTES:
            raise ValueError("only the fixed SentinelAI v2 pipe and request limit are allowed")
        descriptor = wintypes.LPVOID()
        if not self.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
            self._raise_last_error("could not build the restrictive named-pipe security descriptor")
        attributes = _SecurityAttributes(
            ctypes.sizeof(_SecurityAttributes), descriptor, False,
        )
        handle = None
        try:
            handle = self.kernel32.CreateNamedPipeW(
                PIPE_NAME,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                MAX_REQUEST_BYTES,
                MAX_REQUEST_BYTES,
                0,
                ctypes.byref(attributes),
            )
            if handle == INVALID_HANDLE_VALUE:
                self._raise_last_error("could not create the secured local helper pipe")
            if not self.kernel32.ConnectNamedPipe(handle, None):
                error = ctypes.get_last_error()
                if error != ERROR_PIPE_CONNECTED:
                    raise OSError(error, "could not accept a local helper-pipe client")
            caller_sid = self._impersonated_client_sid(handle)
            raw = self._read_message(handle, MAX_REQUEST_BYTES)
            try:
                response = exchange(raw, caller_sid)
            except HelperProtocolError as exc:
                # Protocol errors are closed locally. No unauthenticated reply
                # includes identity, MAC, key, or policy details.
                response = json_error(exc.code)
            if len(response) > MAX_REQUEST_BYTES:
                response = json_error("RESPONSE_TOO_LARGE")
            self._write_message(handle, response)
        finally:
            if handle not in (None, INVALID_HANDLE_VALUE):
                self.kernel32.DisconnectNamedPipe(handle)
                self.kernel32.CloseHandle(handle)
            if descriptor:
                self.kernel32.LocalFree(descriptor)

    def _impersonated_client_sid(self, pipe_handle) -> str:
        if not self.advapi32.ImpersonateNamedPipeClient(pipe_handle):
            self._raise_last_error("could not impersonate named-pipe caller")
        token = wintypes.HANDLE()
        try:
            if not self.advapi32.OpenThreadToken(self.kernel32.GetCurrentThread(), TOKEN_QUERY, True, ctypes.byref(token)):
                self._raise_last_error("could not inspect named-pipe caller token")
            needed = wintypes.DWORD()
            self.advapi32.GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(needed))
            if not needed.value or needed.value > 4096:
                raise OSError("Windows returned an invalid caller-token size")
            buffer = ctypes.create_string_buffer(needed.value)
            if not self.advapi32.GetTokenInformation(token, TOKEN_USER, buffer, needed, ctypes.byref(needed)):
                self._raise_last_error("could not read named-pipe caller identity")
            token_user = ctypes.cast(buffer, ctypes.POINTER(_TokenUser)).contents
            sid_text = wintypes.LPWSTR()
            if not self.advapi32.ConvertSidToStringSidW(token_user.User.Sid, ctypes.byref(sid_text)):
                self._raise_last_error("could not convert named-pipe caller SID")
            try:
                return sid_text.value
            finally:
                self.kernel32.LocalFree(sid_text)
        finally:
            if token:
                self.kernel32.CloseHandle(token)
            self.advapi32.RevertToSelf()

    def _read_message(self, handle, maximum: int) -> bytes:
        buffer = ctypes.create_string_buffer(maximum + 1)
        read = wintypes.DWORD()
        if not self.kernel32.ReadFile(handle, buffer, maximum + 1, ctypes.byref(read), None):
            error = ctypes.get_last_error()
            if error == ERROR_MORE_DATA or read.value > maximum:
                raise HelperProtocolError("REQUEST_TOO_LARGE", "helper request exceeds the configured size limit")
            raise OSError(error, "could not read helper request")
        if read.value > maximum:
            raise HelperProtocolError("REQUEST_TOO_LARGE", "helper request exceeds the configured size limit")
        return buffer.raw[:read.value]

    def _write_message(self, handle, response: bytes) -> None:
        written = wintypes.DWORD()
        if not self.kernel32.WriteFile(handle, response, len(response), ctypes.byref(written), None):
            self._raise_last_error("could not write helper response")
        if written.value != len(response):
            raise OSError("helper response was only partially written")

    def client_exchange(self, pipe_name: str, request: bytes, max_response_bytes: int) -> bytes:
        if pipe_name != PIPE_NAME or len(request) > MAX_REQUEST_BYTES or not 1 <= max_response_bytes <= MAX_REQUEST_BYTES:
            raise ValueError("named-pipe client request violates the fixed transport bounds")
        if not self.kernel32.WaitNamedPipeW(PIPE_NAME, 2000):
            self._raise_last_error("the configured local helper pipe is unavailable")
        handle = self.kernel32.CreateFileW(
            PIPE_NAME,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION,
            None,
        )
        if handle == INVALID_HANDLE_VALUE:
            self._raise_last_error("could not connect to the configured local helper pipe")
        try:
            self._write_message(handle, request)
            return self._read_message(handle, max_response_bytes)
        finally:
            self.kernel32.CloseHandle(handle)


class WindowsNamedPipeClient:
    """Authenticated client; HMAC response verification authenticates the peer."""

    def __init__(self, key_provider, native_api: NativeNamedPipeApi | None = None):
        self.mac = HelperMac(key_provider)
        self.native_api = native_api or CtypesWindowsNamedPipeApi()

    def request(self, request: HelperRequest) -> HelperResponse:
        values = request.model_dump(mode="json")
        values["request_mac"] = self.mac.sign_request(values)
        signed_request = HelperRequest.model_validate(values)
        raw = signed_request.model_dump_json().encode("utf-8")
        if len(raw) > MAX_REQUEST_BYTES:
            raise HelperProtocolError("REQUEST_TOO_LARGE", "helper request exceeds the configured size limit")
        response_bytes = self.native_api.client_exchange(PIPE_NAME, raw, MAX_REQUEST_BYTES)
        if len(response_bytes) > MAX_REQUEST_BYTES:
            raise HelperProtocolError("RESPONSE_TOO_LARGE", "helper response exceeds the configured size limit")
        try:
            response = HelperResponse.model_validate_json(response_bytes)
        except ValidationError as exc:
            raise HelperProtocolError("INVALID_RESPONSE", "helper returned an invalid or unauthenticated response") from exc
        response_values = response.model_dump(mode="json")
        if not self.mac.verify_response(response_values):
            raise HelperProtocolError("INVALID_RESPONSE_MAC", "helper response authentication failed")
        if response.request_id != request.request_id or response.operation_id != request.operation_id:
            raise HelperProtocolError("RESPONSE_BINDING_MISMATCH", "helper response does not match the request")
        return response


def json_error(code: str) -> bytes:
    # A minimal strict error response intentionally has no request echo because
    # request parsing/authentication may not have completed.
    return (f'{{"protocol_version":{PHASE4_PROTOCOL_VERSION},"error":"{code}"}}').encode("ascii")

