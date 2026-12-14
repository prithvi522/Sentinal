"""Mocked MSI upload client test; network smoke runs only when executed directly."""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Any

import requests


BASE_URL = "http://127.0.0.1:8000"


def upload_dummy_msi(base_url: str, post: Callable[..., Any], artifact_path: Path) -> tuple[int, int]:
    """Exercise the login/upload request sequence using the supplied HTTP client."""
    artifact_path.write_bytes(b"MZ" + b"\x00" * 1024)
    try:
        login = post(
            f"{base_url}/api/v1/auth/login",
            json={"email": "ci@example.com", "password": "CIpass@123"},
        )
        if login.status_code != 200:
            raise RuntimeError(f"login failed with HTTP {login.status_code}")
        token = login.json().get("access_token")
        if not token:
            raise RuntimeError("login response did not contain an access token")
        headers = {"Authorization": f"Bearer {token}"}
        with artifact_path.open("rb") as handle:
            upload = post(
                f"{base_url}/api/v1/security/scan-code",
                headers=headers,
                files={"file": (artifact_path.name, handle, "application/octet-stream")},
            )
        return login.status_code, upload.status_code
    finally:
        artifact_path.unlink(missing_ok=True)


def test_upload_msi_request_flow_is_mocked(tmp_path, monkeypatch):
    calls = []

    class FakeResponse:
        def __init__(self, status_code: int, body: dict):
            self.status_code = status_code
            self._body = body

        def json(self):
            return self._body

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/api/v1/auth/login"):
            return FakeResponse(200, {"access_token": "test-token"})
        uploaded_file = kwargs["files"]["file"]
        assert uploaded_file[0] == "dummy_installer.msi"
        assert uploaded_file[1].read(2) == b"MZ"
        assert kwargs["headers"]["Authorization"] == "Bearer test-token"
        return FakeResponse(202, {"status": "accepted"})

    monkeypatch.setattr(requests, "post", fake_post)
    artifact = tmp_path / "dummy_installer.msi"
    assert upload_dummy_msi(BASE_URL, requests.post, artifact) == (200, 202)
    assert len(calls) == 2
    assert not artifact.exists()


def main() -> None:
    """Optional real-server smoke test. This is never run by pytest discovery."""
    login_status, upload_status = upload_dummy_msi(
        BASE_URL,
        requests.post,
        Path(__file__).resolve().parent / "dummy_installer.msi",
    )
    print(f"login HTTP {login_status}; MSI upload HTTP {upload_status}")
    if login_status != 200 or upload_status >= 400:
        raise SystemExit("MSI upload smoke test failed")


if __name__ == "__main__":
    main()
