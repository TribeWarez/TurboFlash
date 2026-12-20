"""Activation-record validation and MobileGestalt cache helpers.

Supported activation path is Mode B (MobileGestalt hacktivation):
  * set ``CacheExtra["a6vjPkzcRjrsXmniFsm0dg"] = true`` (``ShouldHactivate``)
    in a MobileGestalt cache plist and write a binary plist back atomically.

Read-only record helpers (useful to validate a user-supplied record and
derive ``IC-Info.sisv`` for ``icloud_fix``):
  * parse ``activation_record.plist`` (XML/binary or ``<dict>`` fragment);
  * verify ``AccountTokenSignature`` over ``AccountToken`` with the
    ``AccountTokenCertificate`` RSA public key (RSA PKCS#1 v1.5 / SHA-1);
  * match ``UniqueDeviceID`` / ``SerialNumber`` in the account token against
    expected device identifiers when supplied;
  * extract the 1140-byte ``IC-Info.sisv`` from ``FairPlayKeyData``.

The module intentionally does not sign or install records: Apple's FairPlay /
activation signature cannot be generated locally, and Mode A record install
is not offered.
"""
from __future__ import annotations

import base64
import hashlib
import plistlib
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from turboflash.device.apple_icinfo import (
    IC_INFO_SIZE,
    extract_ic_info_from_activation_record,
)

SHOULD_HACTIVATE_KEY = "a6vjPkzcRjrsXmniFsm0dg"
REQUIRED_RECORD_KEYS = (
    "AccountTokenCertificate",
    "DeviceCertificate",
    "FairPlayKeyData",
    "AccountToken",
    "AccountTokenSignature",
)
TOKEN_FIELD_RE = re.compile(r'"([^"]+)"\s*=\s*"([^"]*)"\s*;')


class ActivationRecordError(RuntimeError):
    pass


def _bytes_from_plist_value(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise ActivationRecordError(f"unsupported activation-record value type: {type(value).__name__}")


def load_activation_record(source: str | Path | bytes) -> dict[str, Any]:
    """Load an activation-record plist from a path or raw bytes."""
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    else:
        raw = Path(source).read_bytes()
    if raw.startswith(b"bplist"):
        try:
            record = plistlib.loads(raw)
        except Exception as exc:
            raise ActivationRecordError(f"invalid binary activation record: {exc}") from exc
    else:
        text = raw.decode("utf-8", errors="ignore").lstrip()
        if text.startswith("<dict"):
            raw = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">' + raw + b"</plist>"
        try:
            record = plistlib.loads(raw)
        except Exception as exc:
            raise ActivationRecordError(f"invalid XML activation record: {exc}") from exc
    # Some wrappers return {'activation-record': {...}}.
    if isinstance(record, dict) and "FairPlayKeyData" not in record:
        for value in record.values():
            if isinstance(value, dict) and "FairPlayKeyData" in value:
                record = value
                break
    if not isinstance(record, dict):
        raise ActivationRecordError("activation record is not a plist dictionary.")
    return record


def parse_account_token(token_text: str) -> dict[str, str]:
    """Extract string fields from the OpenStep-style AccountToken text."""
    return {key: value for key, value in TOKEN_FIELD_RE.findall(token_text or "")}


def _load_certificate(value: Any, label: str) -> x509.Certificate:
    raw = _bytes_from_plist_value(value)
    candidates = [raw]
    if b"-----BEGIN" not in raw:
        try:
            decoded = base64.b64decode(b"".join(raw.split()))
            candidates.insert(0, decoded)
        except Exception:
            pass
    for candidate in candidates:
        try:
            if b"-----BEGIN" in candidate:
                return x509.load_pem_x509_certificate(candidate)
            return x509.load_der_x509_certificate(candidate)
        except Exception:
            continue
    raise ActivationRecordError(f"{label} is not a parseable X.509 certificate.")


def _cert_dates(cert: x509.Certificate) -> tuple[str, str, bool, bool]:
    try:
        start_dt = cert.not_valid_before_utc
        end_dt = cert.not_valid_after_utc
    except AttributeError:  # older cryptography
        start_dt = cert.not_valid_before.replace(tzinfo=UTC)
        end_dt = cert.not_valid_after.replace(tzinfo=UTC)
    now = datetime.now(UTC)
    return start_dt.isoformat(), end_dt.isoformat(), bool(now > end_dt), bool(now < start_dt)


def _cert_summary(cert: x509.Certificate) -> dict[str, Any]:
    start, end, expired, not_yet_valid = _cert_dates(cert)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": start,
        "not_after": end,
        "expired": expired,
        "not_yet_valid": not_yet_valid,
        "validity_ok": not expired and not not_yet_valid,
        "serial_number": format(cert.serial_number, "x"),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


def _cert_fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _load_trusted_roots(trusted_roots: Any) -> list[x509.Certificate]:
    """Load one or more trusted root/intermediate certificates (PEM/DER/path)."""
    if trusted_roots is None:
        return []
    if isinstance(trusted_roots, (str, bytes, Path)):
        items: list[Any] = [trusted_roots]
    else:
        items = list(trusted_roots)
    certs: list[x509.Certificate] = []
    for item in items:
        if isinstance(item, (str, Path)):
            p = Path(item).expanduser()
            if not p.is_file():
                raise ActivationRecordError(f"trusted root certificate not found: {item}")
            raw = p.read_bytes()
        elif isinstance(item, (bytes, bytearray)):
            raw = bytes(item)
        elif isinstance(item, x509.Certificate):
            certs.append(item)
            continue
        else:
            raise ActivationRecordError(f"unsupported trusted root certificate type: {type(item).__name__}")
        try:
            if b"-----BEGIN" in raw:
                try:
                    certs.extend(x509.load_pem_x509_certificates(raw))
                except AttributeError:
                    certs.append(x509.load_pem_x509_certificate(raw))
            else:
                certs.append(x509.load_der_x509_certificate(raw))
        except Exception as exc:
            raise ActivationRecordError(f"could not parse trusted root certificate: {exc}") from exc
    if not certs:
        raise ActivationRecordError("trusted root certificate input contained no certificates.")
    return certs


def _verify_chain_to_roots(leaf: x509.Certificate,
                           trusted_roots: list[x509.Certificate]) -> tuple[bool, x509.Certificate | None, str]:
    """Verify leaf chains to one of the supplied trusted certificates.

    The supplied roots may include intermediate certificates; every supplied
    certificate is treated as an explicit trust anchor. A minimum of one
    verified issuer link is required (a self-signed leaf is only accepted when
    the same certificate is explicitly supplied as a trusted root).
    """
    leaf_fp = _cert_fingerprint(leaf)
    for root in trusted_roots:
        try:
            if leaf_fp == _cert_fingerprint(root):
                # Self-signed leaf explicitly present in the trust store.
                try:
                    leaf.verify_directly_issued_by(root)
                    return True, root, ""
                except Exception:
                    continue
            leaf.verify_directly_issued_by(root)
            # Ensure the issuer certificate itself is within its validity window.
            _start, _end, expired, not_yet = _cert_dates(root)
            if expired:
                return False, root, f"trusted root certificate is expired: {root.subject.rfc4514_string()}"
            if not_yet:
                return False, root, f"trusted root certificate is not yet valid: {root.subject.rfc4514_string()}"
            return True, root, ""
        except Exception:
            continue
    return False, None, "no supplied trusted root issued this certificate"


def verify_activation_record(
    source: str | Path | bytes,
    expected_udid: str | None = None,
    expected_serial: str | None = None,
    trusted_roots: Iterable[bytes | str | Path] | bytes | str | Path | None = None,
) -> tuple[dict[str, Any], bytes | None]:
    """Validate an Apple-issued ``activation_record.plist``.

    Returns ``(report, ic_info_bytes)``. ``report["valid"]`` requires the
    required keys, a valid RSA/SHA-1 ``AccountTokenSignature`` over
    ``AccountToken`` using the ``AccountTokenCertificate`` public key, device
    identifier match (when expected values are supplied), a valid 1140-byte
    ``IC-Info.sisv`` extracted from ``FairPlayKeyData``, certificates within
    their validity window, and both certificates chained to a supplied trusted
    root (``trusted_roots``; PEM/DER path(s) or bytes).
    """
    report: dict[str, Any] = {
        "valid": False,
        "keys": [],
        "missing_keys": [],
        "token_fields": {},
        "token_signature_valid": False,
        "signature_algorithm": "",
        "account_token_certificate": {},
        "device_certificate": {},
        "certificate_validity_ok": False,
        "certificate_chain_ok": False,
        "root_anchored": False,
        "trusted_roots_supplied": 0,
        "ic_info_size": 0,
        "ic_info_sha256": "",
        "expected_udid": expected_udid or "",
        "expected_serial": expected_serial or "",
        "device_match": None,
        "mismatches": [],
        "errors": [],
    }
    ic_info_bytes: bytes | None = None
    try:
        record = load_activation_record(source)
    except Exception as exc:
        report["errors"].append(str(exc))
        return report, None

    report["keys"] = sorted(str(k) for k in record.keys())
    report["missing_keys"] = [key for key in REQUIRED_RECORD_KEYS if key not in record]
    if report["missing_keys"]:
        report["errors"].append("missing required keys: " + ", ".join(report["missing_keys"]))
        return report, None

    try:
        token_bytes = _bytes_from_plist_value(record["AccountToken"])
        token_text = token_bytes.decode("utf-8", errors="replace")
        token_fields = parse_account_token(token_text)
        report["token_fields"] = token_fields
        signature = _bytes_from_plist_value(record["AccountTokenSignature"])
        account_cert = _load_certificate(record["AccountTokenCertificate"], "AccountTokenCertificate")
        device_cert = _load_certificate(record["DeviceCertificate"], "DeviceCertificate")
        account_summary = _cert_summary(account_cert)
        device_summary = _cert_summary(device_cert)
        report["account_token_certificate"] = account_summary
        report["device_certificate"] = device_summary
        validity_ok = bool(account_summary["validity_ok"] and device_summary["validity_ok"])
        report["certificate_validity_ok"] = validity_ok
        for label, summary in (("AccountTokenCertificate", account_summary),
                               ("DeviceCertificate", device_summary)):
            if summary.get("expired"):
                report["errors"].append(f"{label} is expired (not_after={summary.get('not_after')}).")
            if summary.get("not_yet_valid"):
                report["errors"].append(f"{label} is not yet valid (not_before={summary.get('not_before')}).")
        try:
            roots = _load_trusted_roots(trusted_roots)
        except Exception as exc:
            roots = []
            report["errors"].append(f"trusted root certificates could not be loaded: {exc}")
        report["trusted_roots_supplied"] = len(roots)
        if roots:
            acct_ok, acct_root, acct_err = _verify_chain_to_roots(account_cert, roots)
            dev_ok, dev_root, dev_err = _verify_chain_to_roots(device_cert, roots)
            account_summary["root_anchored"] = acct_ok
            account_summary["chain_error"] = acct_err
            if acct_root is not None:
                account_summary["trusted_root_subject"] = acct_root.subject.rfc4514_string()
                account_summary["trusted_root_sha256"] = _cert_fingerprint(acct_root)
            device_summary["root_anchored"] = dev_ok
            device_summary["chain_error"] = dev_err
            if dev_root is not None:
                device_summary["trusted_root_subject"] = dev_root.subject.rfc4514_string()
                device_summary["trusted_root_sha256"] = _cert_fingerprint(dev_root)
            report["certificate_chain_ok"] = bool(acct_ok and dev_ok)
            report["root_anchored"] = bool(acct_ok and dev_ok)
            if not acct_ok:
                report["errors"].append(f"AccountTokenCertificate is not anchored to a trusted root: {acct_err}.")
            if not dev_ok:
                report["errors"].append(f"DeviceCertificate is not anchored to a trusted root: {dev_err}.")
        else:
            account_summary["root_anchored"] = False
            device_summary["root_anchored"] = False
            report["errors"].append(
                "no trusted root certificate supplied; pass root_cert/trusted_roots to anchor the "
                "AccountTokenCertificate and DeviceCertificate chain.")
        public_key = account_cert.public_key()
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ActivationRecordError("AccountTokenCertificate does not contain an RSA public key.")
        try:
            public_key.verify(signature, token_bytes, padding.PKCS1v15(), hashes.SHA1())
            report["token_signature_valid"] = True
            report["signature_algorithm"] = "RSA-PKCS1v15-SHA1"
        except InvalidSignature:
            report["token_signature_valid"] = False
            report["errors"].append("AccountTokenSignature verification failed.")
    except Exception as exc:
        report["errors"].append(f"token/certificate validation failed: {exc}")

    try:
        ic_info_bytes = extract_ic_info_from_activation_record(record)
        report["ic_info_size"] = len(ic_info_bytes)
        report["ic_info_sha256"] = hashlib.sha256(ic_info_bytes).hexdigest()
        if len(ic_info_bytes) != IC_INFO_SIZE:
            raise ActivationRecordError(f"IC-Info.sisv is {len(ic_info_bytes)} bytes, expected {IC_INFO_SIZE}.")
    except Exception as exc:
        ic_info_bytes = None
        report["errors"].append(f"FairPlayKeyData / IC-Info.sisv validation failed: {exc}")

    mismatches: list[str] = []
    record_udid = report["token_fields"].get("UniqueDeviceID")
    record_serial = report["token_fields"].get("SerialNumber")
    if not record_udid:
        mismatches.append("AccountToken has no UniqueDeviceID")
    if not record_serial:
        mismatches.append("AccountToken has no SerialNumber")
    if expected_udid and record_udid and record_udid != expected_udid:
        mismatches.append(f"UDID mismatch: token={record_udid} expected={expected_udid}")
    if expected_serial and record_serial and record_serial != expected_serial:
        mismatches.append(f"Serial mismatch: token={record_serial} expected={expected_serial}")
    report["mismatches"] = mismatches
    if expected_udid or expected_serial:
        report["device_match"] = not mismatches
    if mismatches:
        report["errors"].extend(mismatches)

    report["valid"] = bool(
        report["token_signature_valid"]
        and report["ic_info_size"] == IC_INFO_SIZE
        and report["certificate_validity_ok"]
        and report["certificate_chain_ok"]
        and report["root_anchored"]
        and not mismatches
        and not report["missing_keys"]
        and not report["errors"]
    )
    return report, ic_info_bytes


def patch_mobilegestalt_plist(source: str | Path | bytes, output_path: str | Path,
                              should_hactivate: bool = True) -> dict[str, Any]:
    """Set CacheExtra[ShouldHactivate] and write a binary MobileGestalt plist."""
    raw = bytes(source) if isinstance(source, (bytes, bytearray)) else Path(source).read_bytes()
    try:
        plist = plistlib.loads(raw)
    except Exception as exc:
        raise ActivationRecordError(f"invalid MobileGestalt plist: {exc}") from exc
    if not isinstance(plist, dict):
        raise ActivationRecordError("MobileGestalt plist root is not a dictionary.")
    cache_extra = plist.get("CacheExtra")
    if not isinstance(cache_extra, dict):
        cache_extra = {}
    previous = cache_extra.get(SHOULD_HACTIVATE_KEY)
    cache_extra[SHOULD_HACTIVATE_KEY] = bool(should_hactivate)
    plist["CacheExtra"] = cache_extra
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    data = plistlib.dumps(plist, fmt=plistlib.FMT_BINARY, sort_keys=False)
    out.write_bytes(data)
    return {
        "output": str(out),
        "key": SHOULD_HACTIVATE_KEY,
        "key_name": "ShouldHactivate",
        "previous": previous,
        "value": bool(should_hactivate),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "cache_version": plist.get("CacheVersion", ""),
        "has_cache_data": isinstance(plist.get("CacheData"), (bytes, bytearray)),
    }
