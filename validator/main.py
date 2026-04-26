"""Guardrails AI validator for peyeeye PII redaction & rehydration.

Sends each validated string to the peyeeye `/v1/redact` endpoint. If the
response differs from the input, returns a ``FailResult`` whose ``fix_value``
is the redacted text. The session id (or stateless ``skey_…`` rehydration
key) is stashed on the metadata dict so a downstream rehydrate validator (or
the caller) can swap the placeholders back to the original PII.
"""

from __future__ import annotations

import os
from typing import Any, Callable, Dict, List, Optional

try:
    import httpx
except ImportError as exc:  # pragma: no cover - declared in pyproject
    raise ImportError(
        "httpx is required for the peyeeye Guardrails validator. Install with `pip install httpx`."
    ) from exc

from guardrails.validator_base import (
    ErrorSpan,
    FailResult,
    PassResult,
    ValidationResult,
    Validator,
    register_validator,
)

DEFAULT_API_BASE = "https://api.peyeeye.ai"
DEFAULT_TIMEOUT_SECONDS = 15.0


class PEyeEyeValidatorMissingSecrets(Exception):
    """Raised when the peyeeye API key is not configured."""


class PEyeEyeValidatorAPIError(Exception):
    """Raised when the peyeeye API returns an error or unexpected payload."""


@register_validator(name="guardrails/peyeeye", data_type="string")
class PEyeEye(Validator):
    """Detect and redact PII via the peyeeye API.

    Each ``validate`` call posts the string to ``POST /v1/redact``. If the
    redacted result differs from the input, a ``FailResult`` is returned with
    ``fix_value`` set to the redacted text and ``error_spans`` covering the
    redacted regions. Pass ``peyeeye_session_mode="stateless"`` to receive a
    sealed ``skey_...`` rehydration key instead of a server-stored session id.

    The session id (or rehydration key) is written to
    ``metadata["peyeeye_session_id"]`` so a downstream consumer can rehydrate.

    **Key Properties**

    | Property                      | Description                              |
    | ----------------------------- | ---------------------------------------- |
    | Name for `format` attribute   | `guardrails/peyeeye`                     |
    | Supported data types          | `string`                                 |
    | Programmatic fix              | The redacted string returned by peyeeye  |

    Args:
        peyeeye_api_key: Peyeeye API key. Falls back to the ``PEYEEYE_API_KEY``
            environment variable. Required.
        api_base: Base URL of the peyeeye API. Falls back to ``PEYEEYE_API_BASE``
            then ``https://api.peyeeye.ai``.
        peyeeye_locale: BCP-47 locale or ``"auto"`` (default).
        peyeeye_entities: Optional list of entity ids to restrict detection to
            (e.g. ``["EMAIL", "PHONE"]``).
        peyeeye_session_mode: ``"stateful"`` (default) or ``"stateless"``.
        on_fail: Standard guardrails ``on_fail`` policy.
    """

    def __init__(
        self,
        peyeeye_api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        peyeeye_locale: str = "auto",
        peyeeye_entities: Optional[List[str]] = None,
        peyeeye_session_mode: str = "stateful",
        on_fail: Optional[Callable[..., Any]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            on_fail=on_fail,
            peyeeye_locale=peyeeye_locale,
            peyeeye_entities=peyeeye_entities,
            peyeeye_session_mode=peyeeye_session_mode,
            **kwargs,
        )
        resolved_key = peyeeye_api_key or os.environ.get("PEYEEYE_API_KEY")
        if not resolved_key:
            raise PEyeEyeValidatorMissingSecrets(
                "Couldn't get peyeeye api key. Set the PEYEEYE_API_KEY "
                "environment variable or pass peyeeye_api_key=..."
            )
        if peyeeye_session_mode not in ("stateful", "stateless"):
            raise ValueError(
                "peyeeye_session_mode must be 'stateful' or 'stateless', "
                f"got {peyeeye_session_mode!r}"
            )

        self._peyeeye_api_key: str = resolved_key
        self._api_base: str = (
            api_base or os.environ.get("PEYEEYE_API_BASE") or DEFAULT_API_BASE
        ).rstrip("/")
        self._peyeeye_locale: str = peyeeye_locale
        self._peyeeye_entities: Optional[List[str]] = (
            list(peyeeye_entities) if peyeeye_entities else None
        )
        self._peyeeye_session_mode: str = peyeeye_session_mode

    # ------------------------------------------------------------------ public

    def validate(self, value: Any, metadata: Optional[Dict[str, Any]] = None) -> ValidationResult:
        """Redact PII in ``value`` via peyeeye and return a ValidationResult."""
        if metadata is None:
            metadata = {}
        if not isinstance(value, str) or value == "":
            return PassResult()

        body: Dict[str, Any] = {
            "text": [value],
            "locale": self._peyeeye_locale,
        }
        if self._peyeeye_entities:
            body["entities"] = list(self._peyeeye_entities)
        if self._peyeeye_session_mode == "stateless":
            body["session"] = "stateless"

        payload = self._post("/v1/redact", body)

        out_text = payload.get("text") if isinstance(payload, dict) else None
        if not isinstance(out_text, list):
            raise PEyeEyeValidatorAPIError(
                "peyeeye /v1/redact returned unexpected response shape; "
                "refusing to forward unredacted text"
            )
        redacted_texts = [str(x) for x in out_text]
        if len(redacted_texts) != 1:
            raise PEyeEyeValidatorAPIError(
                f"peyeeye /v1/redact returned {len(redacted_texts)} texts for "
                "1 input; refusing to forward partially-redacted data"
            )
        redacted = redacted_texts[0]

        if self._peyeeye_session_mode == "stateless":
            session_id = payload.get("rehydration_key")
        else:
            session_id = payload.get("session_id") or payload.get("session")
        if session_id:
            metadata["peyeeye_session_id"] = session_id

        if redacted == value:
            return PassResult(metadata=metadata)

        error_spans = _diff_error_spans(value, redacted)
        return FailResult(
            error_message="peyeeye detected and redacted PII",
            fix_value=redacted,
            error_spans=error_spans,
            metadata=metadata,
        )

    # --------------------------------------------------------------- internals

    def _post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self._api_base}{path}"
        try:
            response = httpx.post(
                url,
                headers=self._headers(),
                json=body,
                timeout=DEFAULT_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
        except httpx.TimeoutException as exc:
            raise PEyeEyeValidatorAPIError(f"peyeeye {path} timed out") from exc
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status == 401:
                raise PEyeEyeValidatorMissingSecrets("Invalid peyeeye API key") from exc
            if status == 429:
                raise PEyeEyeValidatorAPIError("peyeeye rate limit exceeded") from exc
            raise PEyeEyeValidatorAPIError(f"peyeeye {path} returned {status}") from exc
        except httpx.HTTPError as exc:
            raise PEyeEyeValidatorAPIError(f"peyeeye {path} failed: {exc}") from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise PEyeEyeValidatorAPIError(f"peyeeye {path} returned non-JSON body") from exc
        if not isinstance(data, dict):
            raise PEyeEyeValidatorAPIError(f"peyeeye {path} returned non-object JSON")
        return data

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._peyeeye_api_key}",
            "Content-Type": "application/json",
        }


@register_validator(name="guardrails/peyeeye_rehydrate", data_type="string")
class PEyeEyeRehydrate(Validator):
    """Rehydrate a previously-redacted string via the peyeeye API.

    Reads ``metadata["peyeeye_session_id"]`` (a ``ses_...`` id from a
    stateful session or a ``skey_...`` sealed blob from stateless mode) and
    posts the value to ``POST /v1/rehydrate``. Returns a ``FailResult`` (with
    ``fix_value`` set to the rehydrated text) when something was swapped,
    and ``PassResult()`` when the text is unchanged.

    Args:
        peyeeye_api_key: Peyeeye API key. Falls back to ``PEYEEYE_API_KEY``.
        api_base: Base URL of the peyeeye API. Falls back to ``PEYEEYE_API_BASE``.
        on_fail: Standard guardrails ``on_fail`` policy.
    """

    def __init__(
        self,
        peyeeye_api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        on_fail: Optional[Callable[..., Any]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(on_fail=on_fail, **kwargs)
        resolved_key = peyeeye_api_key or os.environ.get("PEYEEYE_API_KEY")
        if not resolved_key:
            raise PEyeEyeValidatorMissingSecrets(
                "Couldn't get peyeeye api key. Set the PEYEEYE_API_KEY "
                "environment variable or pass peyeeye_api_key=..."
            )
        self._peyeeye_api_key: str = resolved_key
        self._api_base: str = (
            api_base or os.environ.get("PEYEEYE_API_BASE") or DEFAULT_API_BASE
        ).rstrip("/")

    def validate(self, value: Any, metadata: Optional[Dict[str, Any]] = None) -> ValidationResult:
        if metadata is None:
            metadata = {}
        if not isinstance(value, str) or value == "":
            return PassResult()
        session_id = metadata.get("peyeeye_session_id")
        if not session_id:
            raise PEyeEyeValidatorAPIError(
                "PEyeEyeRehydrate requires metadata['peyeeye_session_id'] "
                "(produced by the PEyeEye validator)."
            )

        url = f"{self._api_base}/v1/rehydrate"
        try:
            response = httpx.post(
                url,
                headers={
                    "Authorization": f"Bearer {self._peyeeye_api_key}",
                    "Content-Type": "application/json",
                },
                json={"text": value, "session": session_id},
                timeout=DEFAULT_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            payload = response.json()
        except httpx.TimeoutException as exc:
            raise PEyeEyeValidatorAPIError("peyeeye /v1/rehydrate timed out") from exc
        except httpx.HTTPStatusError as exc:
            raise PEyeEyeValidatorAPIError(
                f"peyeeye /v1/rehydrate returned {exc.response.status_code}"
            ) from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise PEyeEyeValidatorAPIError(f"peyeeye /v1/rehydrate failed: {exc}") from exc

        if not isinstance(payload, dict):
            raise PEyeEyeValidatorAPIError("peyeeye /v1/rehydrate returned non-object JSON")
        rehydrated = payload.get("text")
        if not isinstance(rehydrated, str):
            raise PEyeEyeValidatorAPIError(
                "peyeeye /v1/rehydrate returned unexpected response shape"
            )
        if rehydrated == value:
            return PassResult(metadata=metadata)
        return FailResult(
            error_message="peyeeye rehydrated PII placeholders",
            fix_value=rehydrated,
            metadata=metadata,
        )


# ---------------------------------------------------------------- helpers


def _diff_error_spans(original: str, redacted: str) -> List[ErrorSpan]:
    """Compute character spans in ``original`` that differ from ``redacted``.

    Uses :mod:`difflib` to align the two strings and return one ``ErrorSpan``
    per contiguous deletion in the original.
    """
    import difflib

    differ = difflib.Differ()
    diffs = list(differ.compare(original, redacted))
    spans: List[ErrorSpan] = []
    start: Optional[int] = None
    cursor = 0
    for token in diffs:
        marker = token[0]
        if start is not None and marker != "-":
            spans.append(
                ErrorSpan(
                    start=start,
                    end=cursor,
                    reason=f"PII detected in {original[start:cursor]!r}",
                )
            )
            start = None
        if marker == "-":
            if start is None:
                start = cursor
        if marker != "+":
            cursor += 1
    if start is not None:
        spans.append(
            ErrorSpan(
                start=start,
                end=cursor,
                reason=f"PII detected in {original[start:cursor]!r}",
            )
        )
    return spans
