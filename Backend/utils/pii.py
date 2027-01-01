"""
Shared PII masking utilities for ClaimSync.

Focus:
- Prevent unnecessary persistence, logging, and API exposure of full Aadhaar
  numbers (and field-specific PAN values).
- Context-aware free-text masking avoids accidentally corrupting 12-digit bank
  account numbers, policy numbers, IFSC codes, or unrelated numeric identifiers.
- All masking helpers are idempotent (already-masked values stay unchanged).
"""

from __future__ import annotations

import re

# Horizontal whitespace (spaces, tabs, NBSP, Unicode spaces) + hyphen — never crosses newlines.
_HSEP = r"[ \t\u00a0\u2000-\u200b\u202f\u205f\u3000\-]"

# Formatted 4-4-4 Aadhaar-like pattern supporting space, hyphen, mixed space/hyphen,
# NBSP, and other horizontal whitespace separators without matching across newlines.
# Negative lookbehind/lookahead prevent matching longer numeric/alphanumeric codes
# such as policy numbers (e.g. POL-2026-1234-5678).
_FORMATTED_AADHAAR_RE = re.compile(
    rf"(?<![A-Za-z0-9\-])(\d{{4}}){_HSEP}+(\d{{4}}){_HSEP}+(\d{{4}})(?![A-Za-z0-9\-])"
)

# Contiguous 12-digit Aadhaar-like candidate (used in context-aware free-text masking
# or explicit Aadhaar field checks).
_CONTIGUOUS_AADHAAR_RE = re.compile(
    r"(?<![A-Za-z0-9\-])(\d{12})(?![A-Za-z0-9\-])"
)

# Already-masked Aadhaar format (e.g., XXXX XXXX 9012 or XXXX-XXXX-9012).
_MASKED_AADHAAR_RE = re.compile(
    rf"^[Xx\*]{{4}}{_HSEP}*[Xx\*]{{4}}{_HSEP}*(\d{{4}})$"
)

# Standard Indian PAN format: 5 uppercase letters + 4 digits + 1 uppercase letter.
_PAN_RE = re.compile(r"^[A-Z]{5}\d{4}[A-Z]$")

# Already-masked PAN format (e.g., XXXXXX234F).
_MASKED_PAN_RE = re.compile(r"^[Xx\*]{6}[A-Z0-9]{4}$")

# Context keywords that indicate a nearby contiguous 12-digit number is an Aadhaar ID.
_AADHAAR_CONTEXT_RE = re.compile(
    r"\b(?:aadhaar|aadhar|uidai|unique\s+identification|uid\b|enrol+ment|"
    r"id\s*(?:no|number|#)|identity\s*(?:no|number|proof)|kyc\s*id)\b",
    re.IGNORECASE,
)

# Context keywords that indicate a nearby contiguous 12-digit number is NOT Aadhaar.
_NON_AADHAAR_CONTEXT_RE = re.compile(
    r"\b(?:account|a\/c|acct|bank|ifsc|micr|cheque|passbook|policy|pol\b|lic\b|"
    r"registration|reg\.?\s*no|mobile|phone|tel|fax|reference|ref\.?\s*no|"
    r"invoice|receipt|transaction|utr|order)\b",
    re.IGNORECASE,
)

_CONTEXT_WINDOW = 60


def is_aadhaar_like(value: str | None) -> bool:
    """
    Return True if `value` looks like an unmasked 12-digit Aadhaar number.

    Supports:
    - Contiguous 12 digits (e.g., 234567890123)
    - Space-separated 4-4-4 (e.g., 2345 6789 0123)
    - Hyphen-separated 4-4-4 (e.g., 2345-6789-0123)

    Returns False for already-masked values, PAN codes, and values with invalid
    Aadhaar leading digits (0 or 1) or wrong length.
    """
    if not value or not isinstance(value, str):
        return False
    cleaned = value.strip()
    if _MASKED_AADHAAR_RE.match(cleaned):
        return False
    if _FORMATTED_AADHAAR_RE.fullmatch(cleaned):
        return True
    if _CONTIGUOUS_AADHAAR_RE.fullmatch(cleaned):
        return True
    return False


def is_pan_like(value: str | None) -> bool:
    """Return True if `value` matches an unmasked 10-character Indian PAN format."""
    if not value or not isinstance(value, str):
        return False
    cleaned = value.strip().upper().replace(" ", "")
    if _MASKED_PAN_RE.match(cleaned):
        return False
    return bool(_PAN_RE.fullmatch(cleaned))


def mask_aadhaar_field(value: str | None) -> str:
    """
    Mask an explicit Aadhaar field value to `XXXX XXXX <last4>`.

    Idempotent: already-masked values are normalized/returned safely without
    losing the last four digits. Non-matching strings are returned unchanged.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    cleaned = value.strip()
    if not cleaned:
        return cleaned

    masked_match = _MASKED_AADHAAR_RE.match(cleaned)
    if masked_match:
        return f"XXXX XXXX {masked_match.group(1)}"

    digits_only = re.sub(rf"{_HSEP}", "", cleaned)
    if len(digits_only) == 12 and digits_only.isdigit():
        return f"XXXX XXXX {digits_only[-4:]}"

    return cleaned


def mask_person_name(name: str | None) -> str | None:
    """
    Mask a person's full name for safe pre-verification previews.

    Examples:
        "Asha Patel" -> "A*** P****"
        "R. K. Sharma" -> "*. *. S*****"
        "Subramanian" -> "S*****"
    """
    if not name or not isinstance(name, str):
        return None
    cleaned = re.sub(r"\s+", " ", name.strip())
    if not cleaned:
        return None

    masked_parts: list[str] = []
    for token in cleaned.split(" "):
        has_dot = token.endswith(".")
        core = token[:-1] if has_dot else token
        if len(core) <= 1:
            masked = "*"
        else:
            stars = "*" * max(min(len(core) - 1, 5), 2)
            masked = f"{core[0]}{stars}"
        masked_parts.append(f"{masked}." if has_dot else masked)
    return " ".join(masked_parts)


def mask_phone_number(phone: str | None) -> str | None:
    """
    Mask a phone number so only the last 4 digits are visible (e.g. `XXXXXX3210`).
    """
    if not phone or not isinstance(phone, str):
        return None
    digits = re.sub(r"\D+", "", phone)
    if not digits:
        return None
    if len(digits) > 10 and digits.startswith("91"):
        digits = digits[-10:]
    if len(digits) < 4:
        return "*" * len(digits)
    return f"XXXXXX{digits[-4:]}"


def mask_pan_field(value: str | None) -> str:
    """
    Mask an explicit PAN field value to `XXXXXX<last4>` (preserving last 4 chars).

    Idempotent: already-masked PAN values remain masked.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    cleaned = value.strip().upper().replace(" ", "")
    if not cleaned:
        return cleaned
    if _MASKED_PAN_RE.match(cleaned):
        return f"XXXXXX{cleaned[-4:]}"
    if _PAN_RE.fullmatch(cleaned):
        return f"XXXXXX{cleaned[-4:]}"
    return value.strip()


def mask_id_number_field(value: str | None) -> str:
    """
    Apply field-specific masking to an extracted `id_number` value.

    - Aadhaar-like 12-digit values -> `XXXX XXXX <last4>`
    - PAN-like 10-char values      -> `XXXXXX<last4>`
    - Already-masked values        -> preserved idempotently
    - Other identifiers            -> returned unchanged
    """
    if value is None:
        return ""
    cleaned = str(value).strip()
    if not cleaned:
        return cleaned
    if _MASKED_AADHAAR_RE.match(cleaned) or is_aadhaar_like(cleaned):
        return mask_aadhaar_field(cleaned)
    if _MASKED_PAN_RE.match(cleaned.upper().replace(" ", "")) or is_pan_like(cleaned):
        return mask_pan_field(cleaned)
    return cleaned


def _should_mask_contiguous(text: str, start: int, end: int) -> bool:
    """
    Decide whether a contiguous 12-digit match in free text should be masked.

    Rules:
    - Look at a local window before the match (and a smaller window after).
    - If a non-Aadhaar label (e.g., Account No, Policy No, Phone) appears closer
      immediately before the number than any Aadhaar keyword, keep it intact.
    - If an Aadhaar/UIDAI/ID keyword appears nearby, mask it.
    - Otherwise leave it intact to avoid corrupting unlabelled bank account numbers.
    """
    before = text[max(0, start - _CONTEXT_WINDOW):start]
    same_line_before = before.rsplit("\n", 1)[-1]
    after = text[end:min(len(text), end + 30)].split("\n", 1)[0]

    last_aadhaar_same_line = None
    for m in _AADHAAR_CONTEXT_RE.finditer(same_line_before):
        last_aadhaar_same_line = m.end()

    last_non_aadhaar_same_line = None
    for m in _NON_AADHAAR_CONTEXT_RE.finditer(same_line_before):
        last_non_aadhaar_same_line = m.end()

    if last_non_aadhaar_same_line is not None:
        if last_aadhaar_same_line is None or last_non_aadhaar_same_line > last_aadhaar_same_line:
            return False

    if _AADHAAR_CONTEXT_RE.search(before):
        return True

    if _AADHAAR_CONTEXT_RE.search(after) and not _NON_AADHAAR_CONTEXT_RE.search(same_line_before):
        return True

    return False


def mask_aadhaar_numbers(text: str | None) -> str:
    """
    Context-aware masking of Aadhaar-like numbers in general text (OCR, audit, logs).

    - Always masks formatted 4-4-4 Aadhaar-like groups (`1234 5678 9012` or
      `1234-5678-9012`) unless directly preceded on the same line by a non-Aadhaar
      label (e.g. `Account No:`, `Policy No:`).
    - Masks contiguous 12-digit numbers (`123456789012`) when near Aadhaar/UIDAI/ID
      context and not directly labelled as bank/policy/phone on the same line.
    - Output format: `XXXX XXXX <last4>`.
    - Idempotent: already-masked values remain `XXXX XXXX <last4>`.
    """
    if not text or not isinstance(text, str):
        return "" if text is None else str(text)

    def _replace_formatted(match: re.Match[str]) -> str:
        start = match.start()
        same_line_prefix = text[max(0, start - 35):start].rsplit("\n", 1)[-1]
        if _NON_AADHAAR_CONTEXT_RE.search(same_line_prefix) and not _AADHAAR_CONTEXT_RE.search(same_line_prefix):
            return match.group(0)
        return f"XXXX XXXX {match.group(3)}"

    masked = _FORMATTED_AADHAAR_RE.sub(_replace_formatted, text)

    def _replace_contiguous(match: re.Match[str]) -> str:
        digits = match.group(1)
        if _should_mask_contiguous(masked, match.start(), match.end()):
            return f"XXXX XXXX {digits[-4:]}"
        return digits

    return _CONTIGUOUS_AADHAAR_RE.sub(_replace_contiguous, masked)


VERIFICATION_TEXT_FIELDS = (
    "expected_value",
    "extracted_value",
    "explanation",
    "reviewer_notes",
)


def mask_verification_result_dict(item: dict[str, object]) -> dict[str, object]:
    """Return a copy of a serialized VerificationResult dict with Aadhaar masked."""
    masked = dict(item)
    for key in VERIFICATION_TEXT_FIELDS:
        val = masked.get(key)
        if isinstance(val, str):
            masked[key] = mask_aadhaar_numbers(val)
    return masked
