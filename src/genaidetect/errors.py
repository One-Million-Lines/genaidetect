"""Typed error hierarchy for genaidetect.

Detector *execution* failures are **not** errors here — they are recorded as
``checks`` in the result (see the orchestrator). The exceptions in this module are
reserved for conditions that prevent analysis from starting or that indicate a
malformed request: invalid input, size/type limits and configuration problems.
This mirrors the HTTP status semantics in the specification (section 6.2 / 8.2).
"""

from __future__ import annotations


class GenAIDetectError(Exception):
    """Base class for all genaidetect errors."""

    #: Suggested HTTP status when surfaced through the API.
    http_status: int = 400
    #: Stable, machine-readable error code.
    code: str = "error"


class InvalidInputError(GenAIDetectError):
    """The supplied content could not be interpreted as a valid analysis input."""

    http_status = 400
    code = "invalid_input"


class UnsupportedMediaTypeError(GenAIDetectError):
    """No installed detector can inspect the supplied media type."""

    http_status = 415
    code = "unsupported_media_type"


class ContentTooLargeError(GenAIDetectError):
    """The input exceeds a configured size, dimension or duration limit."""

    http_status = 413
    code = "content_too_large"


class InvalidAnalysisOptionsError(GenAIDetectError):
    """Transport was valid but the requested analysis options are invalid."""

    http_status = 422
    code = "invalid_analysis_options"


class DetectorUnavailableError(GenAIDetectError):
    """A specifically requested detector is not installed or not operational."""

    http_status = 503
    code = "detector_unavailable"


class ConfigurationError(GenAIDetectError):
    """genaidetect is misconfigured (bad policy, unreadable trust list, ...)."""

    http_status = 500
    code = "configuration_error"


class RemoteAdapterError(GenAIDetectError):
    """A remote provider adapter failed. Usually recorded as a check, not raised."""

    http_status = 502
    code = "remote_adapter_error"
