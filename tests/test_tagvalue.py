"""dumps_tag_value: SPDX 2.3 ドキュメント (JSON と同じ dict 表現) を
タグバリュー形式へ直列化する。

生成器は同じドキュメントを JSON (.spdx.json) とタグバリュー (.spdx) の
両形式で出力する。両者の違いは ExternalDocumentRef の SHA1 だけで、
形式ごとに SHA1 連鎖が自己完結するよう retarget_external_refs で
参照先ファイルのハッシュを差し替える。
"""

import pytest

from sbomgen.tagvalue import (
    dumps_tag_value,
    loads_tag_value,
    retarget_external_refs,
)

DOC = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "corelib-1.2.0",
    "documentNamespace": "https://sbom.example.com/spdxdocs/corelib-1.2.0-abcdef",
    "creationInfo": {
        "created": "2026-07-25T00:00:00Z",
        "creators": ["Organization: Example Corp", "Tool: cpp-sbom-generator-0.1.0"],
    },
    "externalDocumentRefs": [
        {
            "externalDocumentId": "DocumentRef-qtbase",
            "spdxDocument": "https://qt.io/spdxdocs/qtbase-fixture-0001",
            "checksum": {"algorithm": "SHA1", "checksumValue": "a" * 40},
        }
    ],
    "packages": [
        {
            "name": "corelib",
            "SPDXID": "SPDXRef-Package-corelib",
            "versionInfo": "1.2.0",
            "supplier": "Organization: Example Corp",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "LicenseRef-MyCompany-Proprietary",
            "licenseDeclared": "LicenseRef-MyCompany-Proprietary",
            "copyrightText": "Copyright (c) 2026 Example Corp",
            "packageFileName": "corelib.dll",
            "checksums": [
                {"algorithm": "SHA1", "checksumValue": "b" * 40},
                {"algorithm": "SHA256", "checksumValue": "c" * 64},
            ],
        },
        {
            "name": "SQLite",
            "SPDXID": "SPDXRef-Package-SQLite",
            "versionInfo": "3.53.3",
            "supplier": "Organization: SQLite Consortium",
            "downloadLocation": "https://www.sqlite.org/sqlite.zip",
            "filesAnalyzed": False,
            "licenseConcluded": "blessing",
            "licenseDeclared": "blessing",
            "copyrightText": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE_MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:generic/sqlite@3.53.3",
                },
                {
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type",
                    "referenceLocator": "cpe:2.3:a:sqlite:sqlite:3.53.3:*:*:*:*:*:*:*",
                },
            ],
        },
    ],
    "relationships": [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-corelib",
        },
        {
            "spdxElementId": "SPDXRef-Package-corelib",
            "relationshipType": "DYNAMIC_LINK",
            "relatedSpdxElement": "DocumentRef-qtbase:SPDXRef-Package-qtbase-Core",
        },
        {
            "spdxElementId": "SPDXRef-Package-corelib",
            "relationshipType": "STATIC_LINK",
            "relatedSpdxElement": "SPDXRef-Package-SQLite",
        },
        {
            # LoadLibrary による実行時ロード — comment でリンク時依存と区別する
            "spdxElementId": "SPDXRef-Package-corelib",
            "relationshipType": "DYNAMIC_LINK",
            "relatedSpdxElement": "DocumentRef-qtbase:SPDXRef-Package-qtbase-Gui",
            "comment": "Loaded at runtime via LoadLibrary; not import-linked.",
        },
    ],
    "hasExtractedLicensingInfos": [
        {
            "licenseId": "LicenseRef-MyCompany-Proprietary",
            "name": "Example Corp Proprietary License",
            "extractedText": (
                "Proprietary software of Example Corp.\n"
                "All rights reserved. Redistribution prohibited."
            ),
        }
    ],
}


@pytest.fixture
def text() -> str:
    return dumps_tag_value(DOC)


def lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln.strip()]


def index_of(text: str, line: str) -> int:
    ls = lines(text)
    assert line in ls, f"line not found: {line!r}"
    return ls.index(line)


class TestDocumentHeader:
    def test_creation_info_tags(self, text):
        for expected in [
            "SPDXVersion: SPDX-2.3",
            "DataLicense: CC0-1.0",
            "SPDXID: SPDXRef-DOCUMENT",
            "DocumentName: corelib-1.2.0",
            "DocumentNamespace: https://sbom.example.com/spdxdocs/corelib-1.2.0-abcdef",
            "Creator: Organization: Example Corp",
            "Creator: Tool: cpp-sbom-generator-0.1.0",
            "Created: 2026-07-25T00:00:00Z",
        ]:
            assert expected in lines(text)

    def test_header_comes_first(self, text):
        # 先頭はセクション見出し (spdx-tools のライタに合わせる)、最初のタグは SPDXVersion
        assert lines(text)[0] == "## Document Information"
        assert next(ln for ln in lines(text) if not ln.startswith("##")) == (
            "SPDXVersion: SPDX-2.3"
        )
        # SPDXID: SPDXRef-DOCUMENT はドキュメントヘッダのもの (Package より前)
        assert index_of(text, "SPDXID: SPDXRef-DOCUMENT") < index_of(
            text, "PackageName: corelib"
        )

    def test_external_document_ref_line_format(self, text):
        assert (
            "ExternalDocumentRef: DocumentRef-qtbase "
            "https://qt.io/spdxdocs/qtbase-fixture-0001 "
            f"SHA1: {'a' * 40}"
        ) in lines(text)

    def test_external_document_refs_precede_creators(self, text):
        assert index_of(text, f"ExternalDocumentRef: DocumentRef-qtbase "
                              f"https://qt.io/spdxdocs/qtbase-fixture-0001 "
                              f"SHA1: {'a' * 40}") < index_of(
            text, "Creator: Organization: Example Corp"
        )


class TestPackages:
    def test_artifact_package_tags(self, text):
        for expected in [
            "PackageName: corelib",
            "SPDXID: SPDXRef-Package-corelib",
            "PackageVersion: 1.2.0",
            "PackageFileName: corelib.dll",
            "PackageSupplier: Organization: Example Corp",
            "PackageDownloadLocation: NOASSERTION",
            "FilesAnalyzed: false",
            f"PackageChecksum: SHA1: {'b' * 40}",
            f"PackageChecksum: SHA256: {'c' * 64}",
            "PackageLicenseConcluded: LicenseRef-MyCompany-Proprietary",
            "PackageLicenseDeclared: LicenseRef-MyCompany-Proprietary",
            "PackageCopyrightText: Copyright (c) 2026 Example Corp",
        ]:
            assert expected in lines(text)

    def test_package_name_precedes_its_spdxid(self, text):
        assert index_of(text, "PackageName: SQLite") < index_of(
            text, "SPDXID: SPDXRef-Package-SQLite"
        )

    def test_external_refs_use_hyphenated_category(self, text):
        # タグバリューでは PACKAGE_MANAGER ではなく PACKAGE-MANAGER
        assert (
            "ExternalRef: PACKAGE-MANAGER purl pkg:generic/sqlite@3.53.3"
            in lines(text)
        )
        assert (
            "ExternalRef: SECURITY cpe23Type "
            "cpe:2.3:a:sqlite:sqlite:3.53.3:*:*:*:*:*:*:*" in lines(text)
        )

    def test_optional_fields_omitted_when_absent(self, text):
        # SQLite は成果物ではないので PackageFileName / PackageChecksum を持たない
        sqlite_block = text.split("PackageName: SQLite", 1)[1]
        assert "PackageFileName:" not in sqlite_block
        assert "PackageChecksum:" not in sqlite_block


class TestRelationships:
    def test_relationship_lines(self, text):
        for expected in [
            "Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-corelib",
            "Relationship: SPDXRef-Package-corelib DYNAMIC_LINK "
            "DocumentRef-qtbase:SPDXRef-Package-qtbase-Core",
            "Relationship: SPDXRef-Package-corelib STATIC_LINK SPDXRef-Package-SQLite",
        ]:
            assert expected in lines(text)

    def test_relationship_comment_follows_relationship(self, text):
        # comment 付き Relationship は直後に RelationshipComment 行が出る
        rel = (
            "Relationship: SPDXRef-Package-corelib DYNAMIC_LINK "
            "DocumentRef-qtbase:SPDXRef-Package-qtbase-Gui"
        )
        ls = lines(text)
        assert ls[index_of(text, rel) + 1] == (
            "RelationshipComment: Loaded at runtime via LoadLibrary; "
            "not import-linked."
        )

    def test_relationship_without_comment_has_no_comment_line(self, text):
        rel = "Relationship: SPDXRef-Package-corelib STATIC_LINK SPDXRef-Package-SQLite"
        ls = lines(text)
        assert not ls[index_of(text, rel) + 1].startswith("RelationshipComment:")


class TestExtractedLicensingInfo:
    def test_multiline_text_uses_text_block(self, text):
        assert "LicenseID: LicenseRef-MyCompany-Proprietary" in lines(text)
        assert "LicenseName: Example Corp Proprietary License" in lines(text)
        assert (
            "ExtractedText: <text>Proprietary software of Example Corp.\n"
            "All rights reserved. Redistribution prohibited.</text>"
        ) in text

    def test_license_id_precedes_extracted_text(self, text):
        assert index_of(text, "LicenseID: LicenseRef-MyCompany-Proprietary") < index_of(
            text, "LicenseName: Example Corp Proprietary License"
        )


class TestRetargetExternalRefs:
    def test_replaces_checksum_by_namespace(self):
        out = retarget_external_refs(
            DOC, {"https://qt.io/spdxdocs/qtbase-fixture-0001": "d" * 40}
        )
        assert out["externalDocumentRefs"][0]["checksum"]["checksumValue"] == "d" * 40

    def test_unknown_namespace_left_untouched(self):
        out = retarget_external_refs(DOC, {"https://other.example/doc": "e" * 40})
        assert out["externalDocumentRefs"][0]["checksum"]["checksumValue"] == "a" * 40

    def test_original_document_not_mutated(self):
        retarget_external_refs(
            DOC, {"https://qt.io/spdxdocs/qtbase-fixture-0001": "d" * 40}
        )
        assert DOC["externalDocumentRefs"][0]["checksum"]["checksumValue"] == "a" * 40

    def test_document_without_external_refs(self):
        out = retarget_external_refs({"name": "x"}, {"ns": "f" * 40})
        assert out == {"name": "x"}


class TestSpdxToolsRoundTrip:
    def test_parses_and_validates_as_spdx_2_3(self, text, tmp_path):
        from spdx_tools.spdx.parser.parse_anything import parse_file
        from spdx_tools.spdx.validation.document_validator import (
            validate_full_spdx_document,
        )

        path = tmp_path / "corelib-1.2.0.spdx"
        path.write_text(text, encoding="utf-8")
        document = parse_file(str(path))
        assert validate_full_spdx_document(document) == []

    def test_round_trip_preserves_relations_and_refs(self, text, tmp_path):
        from spdx_tools.spdx.parser.parse_anything import parse_file

        path = tmp_path / "corelib-1.2.0.spdx"
        path.write_text(text, encoding="utf-8")
        document = parse_file(str(path))

        assert document.creation_info.document_namespace == DOC["documentNamespace"]
        assert {p.spdx_id for p in document.packages} == {
            "SPDXRef-Package-corelib",
            "SPDXRef-Package-SQLite",
        }
        related = {
            (r.spdx_element_id, r.relationship_type.name, r.related_spdx_element_id)
            for r in document.relationships
        }
        assert (
            "SPDXRef-Package-corelib",
            "DYNAMIC_LINK",
            "DocumentRef-qtbase:SPDXRef-Package-qtbase-Core",
        ) in related
        ref = document.creation_info.external_document_refs[0]
        assert ref.document_ref_id == "DocumentRef-qtbase"
        assert ref.checksum.value == "a" * 40

    def test_round_trip_preserves_relationship_comment(self, text, tmp_path):
        from spdx_tools.spdx.parser.parse_anything import parse_file

        path = tmp_path / "corelib-1.2.0.spdx"
        path.write_text(text, encoding="utf-8")
        document = parse_file(str(path))

        runtime = next(
            r
            for r in document.relationships
            if r.related_spdx_element_id
            == "DocumentRef-qtbase:SPDXRef-Package-qtbase-Gui"
        )
        assert runtime.comment == (
            "Loaded at runtime via LoadLibrary; not import-linked."
        )


class TestLoadsTagValue:
    """タグバリュー形式の SPDX ドキュメントを JSON と同じ dict 表現に読み込む。

    受領 SBOM がタグバリューでのみ提供される場合に使う。必要なのは
    参照を張るための最小限 (DocumentNamespace / Package / Relationship)。
    """

    @pytest.fixture
    def doc(self, extlib_sbom_file):
        return loads_tag_value(extlib_sbom_file.read_text(encoding="utf-8"))

    def test_document_namespace(self, doc):
        assert doc["documentNamespace"] == (
            "https://extvendor.example.net/spdxdocs/"
            "extlib-3.1.0-66666666-7777-8888-9999-aaaaaaaaaaaa"
        )

    def test_packages_keep_name_and_spdxid(self, doc):
        assert [(p["name"], p["SPDXID"]) for p in doc["packages"]] == [
            ("zlib", "SPDXRef-Package-extlib-zlib"),
            ("extlib", "SPDXRef-Package-extlib"),
        ]

    def test_file_section_is_not_a_package(self, doc):
        # FileName の直後の SPDXID を Package として拾わない
        assert all(
            p["SPDXID"] != "SPDXRef-File-extlib-dll" for p in doc["packages"]
        )

    def test_relationships(self, doc):
        assert {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-extlib",
        } in doc["relationships"]

    def test_text_block_is_skipped(self, doc):
        # <text> ブロック内のタグに見える行は解析しない
        assert all(p["name"] != "not-a-package" for p in doc["packages"])
        assert "must-not-be-parsed" not in doc["documentNamespace"]

    def test_round_trip_with_dumps(self):
        # 自分で書いたタグバリューを読み戻せる
        parsed = loads_tag_value(dumps_tag_value(DOC))
        assert parsed["documentNamespace"] == DOC["documentNamespace"]
        assert [(p["name"], p["SPDXID"]) for p in parsed["packages"]] == [
            (p["name"], p["SPDXID"]) for p in DOC["packages"]
        ]
        for rel in DOC["relationships"]:
            assert {
                "spdxElementId": rel["spdxElementId"],
                "relationshipType": rel["relationshipType"],
                "relatedSpdxElement": rel["relatedSpdxElement"],
            } in parsed["relationships"]
