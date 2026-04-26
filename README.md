# Overview

| Developed by | [peyeeye](https://peyeeye.ai) |
| --- | --- |
| Date of development | Apr 25, 2026 |
| Validator type | PII / Format |
| License | Apache 2 |
| Input/Output | Input & Output |

## Description

### Intended Use

`PEyeEye` is a Guardrails AI validator that sends each validated string to
the [peyeeye](https://peyeeye.ai) PII redaction API. If peyeeye finds PII,
the validator returns a `FailResult` whose `fix_value` is the redacted text
(with placeholder tokens like `[EMAIL_1]`, `[PHONE_2]`). The session id
returned by peyeeye is stashed in `metadata["peyeeye_session_id"]` so a
downstream `PEyeEyeRehydrate` validator (or any caller) can swap the
placeholders back to the original values via `POST /v1/rehydrate`.

Two session modes are supported:

- `stateful` (default): peyeeye stores the token-to-value mapping under a
  `ses_…` id. Rehydrate references the id.
- `stateless`: peyeeye returns a sealed `skey_…` AEAD blob; nothing is
  retained server-side. Rehydrate decrypts the blob on each call.

### Requirements

* Dependencies:
    - `guardrails-ai >= 0.4.0`
    - `httpx >= 0.24`
    - `pydantic >= 2`

* API keys / env vars:
    - `PEYEEYE_API_KEY` — your peyeeye API key (required).
    - `PEYEEYE_API_BASE` — optional override of the API base URL. Defaults to
      `https://api.peyeeye.ai`.

  Get a free key at [peyeeye.ai](https://peyeeye.ai).

## Installation

```bash
guardrails hub install hub://peyeeye/peyeeye
```

## Usage Examples

### Redact PII before sending to an LLM

```python
from guardrails.hub import PEyeEye
from guardrails import Guard

guard = Guard().use(
    PEyeEye(
        peyeeye_session_mode="stateful",  # or "stateless"
        on_fail="fix",                     # auto-apply the redacted fix_value
    )
)

result = guard.validate("Email me at jane.doe@acme.com or +1-415-555-0142.")
print(result.validated_output)
# -> "Email me at [EMAIL_1] or [PHONE_1]."

session_id = result.metadata["peyeeye_session_id"]  # ses_… or skey_…
```

### Rehydrate the LLM's output

`PEyeEyeRehydrate` reads `metadata["peyeeye_session_id"]` and posts the
value to `POST /v1/rehydrate`:

```python
from guardrails.hub import PEyeEyeRehydrate
from guardrails import Guard

rehydrate = Guard().use(PEyeEyeRehydrate(on_fail="fix"))

llm_response = "Got it — I'll write to [EMAIL_1] tomorrow."
result = rehydrate.validate(
    llm_response,
    metadata={"peyeeye_session_id": session_id},
)
print(result.validated_output)
# -> "Got it — I'll write to jane.doe@acme.com tomorrow."
```

### Restrict detection to specific entities

```python
PEyeEye(peyeeye_entities=["EMAIL", "PHONE"])
```

### Override the locale

```python
PEyeEye(peyeeye_locale="en-US")
```

# API Reference

**`__init__(...)`**

Initializes a new instance of `PEyeEye`.

**Parameters**
- **`peyeeye_api_key`** *(str, optional)*: Peyeeye API key. Falls back to the
  `PEYEEYE_API_KEY` environment variable. Raises
  `PEyeEyeValidatorMissingSecrets` if neither is set.
- **`api_base`** *(str, optional)*: Peyeeye API base URL. Falls back to
  `PEYEEYE_API_BASE`, then `https://api.peyeeye.ai`.
- **`peyeeye_locale`** *(str)*: BCP-47 locale or `"auto"` (default).
- **`peyeeye_entities`** *(List[str], optional)*: Restrict detection to a
  subset of entity ids (e.g. `["EMAIL", "PHONE"]`).
- **`peyeeye_session_mode`** *(str)*: `"stateful"` (default) or `"stateless"`.
- **`on_fail`** *(str | Callable)*: Standard guardrails `on_fail` policy.
  One of `reask`, `fix`, `filter`, `refrain`, `noop`, `exception`,
  `fix_reask`, or a callable.

**`validate(self, value, metadata) -> ValidationResult`**

Posts `value` to `POST /v1/redact`. Returns:

- `PassResult()` if peyeeye returned the input unchanged (no PII detected),
  or if `value` is empty / not a string.
- `FailResult(error_message="peyeeye detected and redacted PII",
  fix_value=redacted, error_spans=[...])` otherwise.

The returned session id is written to `metadata["peyeeye_session_id"]`.

**Errors**

- `PEyeEyeValidatorMissingSecrets` — missing/invalid API key.
- `PEyeEyeValidatorAPIError` — timeouts, non-2xx responses, malformed
  payloads, or shape mismatches. The validator never silently forwards
  unredacted text on error.

# Disclosure

Built and maintained by the team behind [peyeeye.ai](https://peyeeye.ai).
Issues and PRs welcome at
[github.com/peyeeye/guardrails-validator-peyeeye](https://github.com/peyeeye/guardrails-validator-peyeeye).
