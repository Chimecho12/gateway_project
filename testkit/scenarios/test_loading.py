"""적재 단계 시험: 서명·본문이 맞지 않으면 게이트웨이가 기동하지 않는다(실패 시 차단)."""
from __future__ import annotations

import pytest

from backend.catalog.store import CatalogError, CatalogStore
from backend.common.signing import KeyRing, SigningKey, sign_object
from backend.gateway.core.labels.registry import RegistryError, RegistryStore
from testkit.fixtures import DOCUMENTS, sign_catalog, sign_registry


def test_catalog_tampered_template_rejected():
    admin = SigningKey.generate("CAT-ADMIN-01")
    templates, slots = sign_catalog(admin)
    templates[0]["user"] = templates[0]["user"] + "\n{{slot:length}}"
    with pytest.raises(CatalogError):
        CatalogStore.from_signed(templates, slots, KeyRing([admin.verify_key()]))


def test_catalog_unknown_placeholder_rejected():
    admin = SigningKey.generate("CAT-ADMIN-01")
    templates, slots = CatalogStore.load_sources()
    bad = dict(templates[2], user="{{free}} {{raw_input}}")
    with pytest.raises(CatalogError):
        CatalogStore.from_signed([sign_object(admin, bad)], [sign_object(admin, s) for s in slots], KeyRing([admin.verify_key()]))


def test_catalog_non_o_template_rejected():
    admin = SigningKey.generate("CAT-ADMIN-01")
    templates, slots = CatalogStore.load_sources()
    bad = dict(templates[2], grade="S")
    with pytest.raises(CatalogError):
        CatalogStore.from_signed([sign_object(admin, bad)], [sign_object(admin, s) for s in slots], KeyRing([admin.verify_key()]))


def test_registry_content_tampered_rejected():
    classifier = SigningKey.generate("CLS-001")
    contents = {k: v["content"] for k, v in DOCUMENTS.items()}
    contents["D-2001"] = contents["D-2001"].replace("내부 검토", "공개 검토")
    with pytest.raises(RegistryError):
        RegistryStore.build(sign_registry(classifier, DOCUMENTS), contents, KeyRing([classifier.verify_key()]))


def test_registry_grade_downgrade_without_signature_rejected():
    classifier = SigningKey.generate("CLS-001")
    entries = sign_registry(classifier, DOCUMENTS)
    for e in entries:
        if e["doc_id"] == "D-2001":
            e["grade"] = "O"
    contents = {k: v["content"] for k, v in DOCUMENTS.items()}
    with pytest.raises(RegistryError):
        RegistryStore.build(entries, contents, KeyRing([classifier.verify_key()]))
