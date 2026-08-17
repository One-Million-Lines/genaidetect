"""Provider adapter gating tests (spec 5.5, 12.1): disabled unless permitted."""

from __future__ import annotations

import asyncio

import pytest

from genaidetect.detectors.base import DetectorSkip
from genaidetect.mime import Modality
from genaidetect.models import AnalysisContext, ContentInput
from genaidetect.providers.openai_verify import OpenAIVerifyAdapter


def _image() -> ContentInput:
    return ContentInput(
        modality=Modality.IMAGE,
        media_type="image/png",
        size_bytes=16,
        sha256="a" * 64,
        data=b"\x89PNG\r\n\x1a\n" + b"\x00" * 8,
    )


def test_local_only_blocks_remote() -> None:
    adapter = OpenAIVerifyAdapter()
    ctx = AnalysisContext(local_only=True, allow_remote=False)
    with pytest.raises(DetectorSkip) as exc:
        asyncio.run(adapter.analyze(_image(), ctx))
    assert exc.value.reason == "remote_not_permitted"


def test_allowed_but_unconfigured_skips() -> None:
    adapter = OpenAIVerifyAdapter()
    ctx = AnalysisContext(allow_remote=True, local_only=False)
    with pytest.raises(DetectorSkip) as exc:
        asyncio.run(adapter.analyze(_image(), ctx))
    assert exc.value.reason == "provider_adapter_not_configured"


def test_configured_and_allowed_reaches_verify() -> None:
    adapter = OpenAIVerifyAdapter()
    ctx = AnalysisContext(
        allow_remote=True,
        local_only=False,
        detector_config={
            "openai_verify": {"enabled": True, "credentials_ref": "env:OPENAI_KEY"}
        },
    )
    # The base _verify is a gated stub; the point is the gate opened, not the call.
    with pytest.raises(DetectorSkip) as exc:
        asyncio.run(adapter.analyze(_image(), ctx))
    assert exc.value.reason == "adapter_not_implemented"


def test_adapter_declares_content_leaves_deployment() -> None:
    adapter = OpenAIVerifyAdapter()
    assert adapter.manifest.privacy.value == "content_leaves_deployment"
    assert adapter.manifest.execution.value == "remote"
    assert adapter.manifest.enabled_by_default is False
