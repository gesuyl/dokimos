"""Classify a bundled component as app-owned or vendor/Apple-runtime.

Bundled dylibs and frameworks are where the checks used to drown in noise: an
app that ships the Swift runtime (``libswift*.dylib``) or a third-party SDK
(Parse, Realm, Flurry, ...) produces thousands of "high-entropy" strings and
per-component hardening findings that say nothing about the app. These
predicates let a check keep app-owned signal and drop the vendor noise.
"""

from __future__ import annotations

import os


def is_apple_runtime(archive_path: str) -> bool:
    """Whether ``archive_path`` is an Apple-bundled runtime dylib.

    Swift's back-deployment dylibs (``libswiftCore.dylib``,
    ``libswiftFoundation.dylib``, the app-root ``libswiftRemoteMirror.dylib``)
    are shipped by Xcode, not the app; their hardening/entropy profile is
    meaningless for the app being assessed.
    """
    name = os.path.basename(archive_path).lower()
    return name.startswith("libswift")


def is_bundled_framework(archive_path: str) -> bool:
    """Whether ``archive_path`` lives under ``Frameworks/`` (a bundled SDK)."""
    return "/Frameworks/" in archive_path


def is_vendor_component(archive_path: str) -> bool:
    """Whether a component is best treated as vendor, not app code.

    True for Apple runtime dylibs and for anything under ``Frameworks/`` (
    third-party SDKs and embedded frameworks). App extensions under
    ``PlugIns/`` and the main binary are *not* vendor.
    """
    return is_apple_runtime(archive_path) or is_bundled_framework(archive_path)
