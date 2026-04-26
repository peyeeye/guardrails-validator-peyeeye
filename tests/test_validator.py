"""Tests for the peyeeye Guardrails validator.

Run:
    pytest -v

These tests are mock-only — they never hit the live peyeeye API.
"""

from __future__ import annotations

import json
from typing import Any, Dict
from unittest.mock import patch

import httpx
import pytest

from validator import (
    PEyeEye,
    PEyeEyeRehydrate,
    PEyeEyeValidatorAPIError,
    PEyeEyeValidatorMissingSecrets,
)

# ---------------------------------------------------------------- helpers


class _StubResponse:
    """Minimal httpx.Response stand-in for unit tests."""

    def __init__(
        self,
        status_code: int = 200,
        json_body: Any = None,
        raise_for_status_exc: Exception | None = None,
        text: str | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_body = json_body
        self._raise_for_status_exc = raise_for_status_exc
        self.text = text or (json.dumps(json_body) if json_body is not None else "")

    def json(self) -> Any:
        if self._json_body is None:
            raise ValueError("no json body")
        return self._json_body

    def raise_for_status(self) -> None:
        if self._raise_for_status_exc is not None:
            raise self._raise_for_status_exc


def _make_request() -> httpx.Request:
    return httpx.Request("POST", "https://api.peyeeye.ai/v1/redact")


# ---------------------------------------------------------------- fixtures


@pytest.fixture(autouse=True)
def _set_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PEYEEYE_API_KEY", "test-key")


# ---------------------------------------------------------------- tests


def test_missing_api_key_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PEYEEYE_API_KEY", raising=False)
    with pytest.raises(PEyeEyeValidatorMissingSecrets):
        PEyeEye()


def test_invalid_session_mode_raises() -> None:
    with pytest.raises(ValueError, match="peyeeye_session_mode"):
        PEyeEye(peyeeye_session_mode="not-a-mode")


def test_no_pii_passes() -> None:
    validator = PEyeEye()
    response = _StubResponse(
        status_code=200,
        json_body={"text": ["hello world"], "session_id": "ses_abc"},
    )
    metadata: Dict[str, Any] = {}
    with patch("validator.main.httpx.post", return_value=response) as mocked:
        result = validator.validate("hello world", metadata)
    mocked.assert_called_once()
    assert result.outcome == "pass"
    # session id is still recorded in metadata
    assert metadata["peyeeye_session_id"] == "ses_abc"


def test_pii_detected_returns_fail_with_fix_value() -> None:
    validator = PEyeEye()
    redacted = "Email me at [EMAIL_1]."
    response = _StubResponse(
        status_code=200,
        json_body={"text": [redacted], "session_id": "ses_xyz"},
    )
    metadata: Dict[str, Any] = {}
    with patch("validator.main.httpx.post", return_value=response):
        result = validator.validate("Email me at jane@acme.com.", metadata)
    assert result.outcome == "fail"
    assert getattr(result, "fix_value") == redacted
    assert metadata["peyeeye_session_id"] == "ses_xyz"
    # error spans should cover at least one redacted region
    assert getattr(result, "error_spans")
    span = getattr(result, "error_spans")[0]
    assert span.start < span.end


def test_stateless_mode_caches_rehydration_key() -> None:
    validator = PEyeEye(peyeeye_session_mode="stateless")
    response = _StubResponse(
        status_code=200,
        json_body={"text": ["[EMAIL_1]"], "rehydration_key": "skey_blob"},
    )
    metadata: Dict[str, Any] = {}
    captured: Dict[str, Any] = {}

    def _fake_post(url: str, **kwargs: Any) -> _StubResponse:
        captured["body"] = kwargs.get("json")
        return response

    with patch("validator.main.httpx.post", side_effect=_fake_post):
        result = validator.validate("a@b.com", metadata)
    assert result.outcome == "fail"
    assert metadata["peyeeye_session_id"] == "skey_blob"
    # body should request stateless mode
    assert captured["body"]["session"] == "stateless"


def test_unexpected_shape_raises() -> None:
    validator = PEyeEye()
    response = _StubResponse(
        status_code=200,
        json_body={"text": "not-a-list", "session_id": "ses_abc"},
    )
    with patch("validator.main.httpx.post", return_value=response):
        with pytest.raises(PEyeEyeValidatorAPIError, match="unexpected response shape"):
            validator.validate("hello", {})


def test_length_mismatch_raises() -> None:
    """API returns 0 texts for a 1-input request -> raise, never passthrough."""
    validator = PEyeEye()
    response = _StubResponse(
        status_code=200,
        json_body={"text": [], "session_id": "ses_abc"},
    )
    with patch("validator.main.httpx.post", return_value=response):
        with pytest.raises(PEyeEyeValidatorAPIError, match="returned 0 texts"):
            validator.validate("hello", {})


def test_network_error_raises_typed() -> None:
    validator = PEyeEye()
    with patch(
        "validator.main.httpx.post",
        side_effect=httpx.ConnectError("boom", request=_make_request()),
    ):
        with pytest.raises(PEyeEyeValidatorAPIError, match="failed"):
            validator.validate("hello", {})


def test_timeout_raises_typed() -> None:
    validator = PEyeEye()
    with patch(
        "validator.main.httpx.post",
        side_effect=httpx.ReadTimeout("slow", request=_make_request()),
    ):
        with pytest.raises(PEyeEyeValidatorAPIError, match="timed out"):
            validator.validate("hello", {})


def test_401_raises_missing_secrets() -> None:
    validator = PEyeEye()
    request = _make_request()
    response_401 = httpx.Response(401, request=request, content=b"unauthorized")
    response = _StubResponse(
        status_code=401,
        raise_for_status_exc=httpx.HTTPStatusError("401", request=request, response=response_401),
    )
    with patch("validator.main.httpx.post", return_value=response):
        with pytest.raises(PEyeEyeValidatorMissingSecrets):
            validator.validate("hello", {})


def test_429_raises_rate_limit() -> None:
    validator = PEyeEye()
    request = _make_request()
    response_429 = httpx.Response(429, request=request, content=b"slow down")
    response = _StubResponse(
        status_code=429,
        raise_for_status_exc=httpx.HTTPStatusError("429", request=request, response=response_429),
    )
    with patch("validator.main.httpx.post", return_value=response):
        with pytest.raises(PEyeEyeValidatorAPIError, match="rate limit"):
            validator.validate("hello", {})


def test_request_body_includes_locale_and_entities() -> None:
    validator = PEyeEye(
        peyeeye_locale="en-US",
        peyeeye_entities=["EMAIL", "PHONE"],
    )
    response = _StubResponse(
        status_code=200,
        json_body={"text": ["hi"], "session_id": "ses_x"},
    )
    captured: Dict[str, Any] = {}

    def _fake_post(url: str, **kwargs: Any) -> _StubResponse:
        captured.update(kwargs)
        return response

    with patch("validator.main.httpx.post", side_effect=_fake_post):
        validator.validate("hi", {})

    body = captured["json"]
    assert body["text"] == ["hi"]
    assert body["locale"] == "en-US"
    assert body["entities"] == ["EMAIL", "PHONE"]
    assert "session" not in body  # stateful default => no key
    assert captured["headers"]["Authorization"] == "Bearer test-key"


def test_empty_string_passes_without_api_call() -> None:
    validator = PEyeEye()
    with patch("validator.main.httpx.post") as mocked:
        result = validator.validate("", {})
    assert result.outcome == "pass"
    mocked.assert_not_called()


# ---------------------------------------------------------------- rehydrate


def test_rehydrate_passes_when_unchanged() -> None:
    rehydrate = PEyeEyeRehydrate()
    response = _StubResponse(
        status_code=200,
        json_body={"text": "no placeholders here", "replaced": 0},
    )
    with patch("validator.main.httpx.post", return_value=response):
        result = rehydrate.validate(
            "no placeholders here",
            {"peyeeye_session_id": "ses_xyz"},
        )
    assert result.outcome == "pass"


def test_rehydrate_returns_fix_value_when_swapped() -> None:
    rehydrate = PEyeEyeRehydrate()
    response = _StubResponse(
        status_code=200,
        json_body={"text": "hi jane@acme.com", "replaced": 1},
    )
    with patch("validator.main.httpx.post", return_value=response):
        result = rehydrate.validate(
            "hi [EMAIL_1]",
            {"peyeeye_session_id": "ses_xyz"},
        )
    assert result.outcome == "fail"
    assert getattr(result, "fix_value") == "hi jane@acme.com"


def test_rehydrate_without_session_id_raises() -> None:
    rehydrate = PEyeEyeRehydrate()
    with pytest.raises(PEyeEyeValidatorAPIError, match="peyeeye_session_id"):
        rehydrate.validate("hi [EMAIL_1]", {})
