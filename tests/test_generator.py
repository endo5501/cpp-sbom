"""generate_sboms: CMake が出力したビルドマニフェスト (JSON) から
リポジトリ単位 + 製品単位の SPDX 2.3 ドキュメントを生成する。

各ドキュメントは JSON (.spdx.json) とタグバリュー (.spdx) の両形式で
出力される。ExternalDocumentRef の SHA1 連鎖は形式ごとに自己完結する
(JSON 版は参照先の .spdx.json、タグバリュー版は参照先の .spdx を指す)。
"""

import json
from pathlib import Path

import pytest

from conftest import sha1_of, sha256_of

from sbomgen.generator import generate_sboms


def make_fake_binary(bin_dir: Path, filename: str) -> Path:
    path = bin_dir / filename
    path.write_bytes(f"FAKE-PE-BINARY:{filename}".encode())
    return path


@pytest.fixture
def manifest(
    tmp_path,
    qt_sbom_dir,
    vendor_sbom_file,
    dynlib_sbom_file,
    extlib_sbom_file,
    exttool_sbom_file,
):
    """実プロジェクト構成を模したビルドマニフェスト (CMake の file(GENERATE) 出力相当)"""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    files = {
        name: make_fake_binary(bin_dir, filename)
        for name, filename in [
            ("corelib", "corelib.dll"),
            ("gui1lib", "gui1lib.dll"),
            ("gui2lib", "gui2lib.dll"),
            ("pluginlib", "pluginlib.dll"),
            ("app1", "app1.exe"),
            ("app2", "app2.exe"),
            ("service", "service.exe"),
        ]
    }
    return {
        "qt_sbom_dir": str(qt_sbom_dir),
        "supplier": "Organization: Example Corp",
        "supplier_url": "https://sbom.example.com",
        "namespace_base": "https://sbom.example.com/spdxdocs",
        "build_id": "test-build-1",
        "targets": [
            {
                "name": "sqlite",
                "type": "STATIC_LIBRARY",
                "repo": "sqlite",
                "version": "3.53.3",
                "links": [],
                "describe": {
                    "name": "SQLite",
                    "version": "3.53.3",
                    "license": "blessing",
                    "supplier": "Organization: SQLite Consortium",
                    "purl": "pkg:generic/sqlite@3.53.3",
                    "cpe": "cpe:2.3:a:sqlite:sqlite:3.53.3:*:*:*:*:*:*:*",
                    "download": "https://www.sqlite.org/2026/sqlite-amalgamation-3530300.zip",
                },
            },
            {
                "name": "corelib",
                "type": "SHARED_LIBRARY",
                "repo": "corelib",
                "version": "1.2.0",
                "file": str(files["corelib"]),
                "links": ["Qt6::Core", "sqlite"],
                "license_declared": "LicenseRef-MyCompany-Proprietary",
                "license_concluded": "LicenseRef-MyCompany-Proprietary",
                "copyright": "Copyright (c) 2026 Example Corp",
            },
            {
                "name": "gui1lib",
                "type": "SHARED_LIBRARY",
                "repo": "gui1lib",
                "version": "2.0.1",
                "file": str(files["gui1lib"]),
                # Extlib は SBOM をタグバリュー形式でのみ受領したライブラリ
                "links": [
                    "Qt6::Core",
                    "Qt6::Widgets",
                    "Qt6::Xml",
                    "Extlib::extlib",
                ],
            },
            {
                "name": "gui2lib",
                "type": "SHARED_LIBRARY",
                "repo": "gui2lib",
                "version": "2.1.0",
                "file": str(files["gui2lib"]),
                "links": ["Qt6::Core", "Qt6::Widgets", "Qt6::Core5Compat"],
            },
            {
                # 自前ビルドの DLL だが、リンクせず LoadLibrary で実行時ロードされる
                # (repo 名は意図的に "app2" より辞書順で後 — 生成順が runtime_deps
                #  を考慮したトポロジカル順であることを確かめる)
                "name": "pluginlib",
                "type": "SHARED_LIBRARY",
                "repo": "pluginlib",
                "version": "0.3.0",
                "file": str(files["pluginlib"]),
                "links": ["Qt6::Core"],
            },
            {
                "name": "app1",
                "type": "EXECUTABLE",
                "repo": "app1",
                "version": "1.0.0",
                "file": str(files["app1"]),
                "links": [
                    "Qt6::Core",
                    "Qt6::Widgets",
                    "corelib",
                    "gui1lib",
                    "Vendorlib::vendorlib",
                ],
            },
            {
                "name": "app2",
                "type": "EXECUTABLE",
                "repo": "app2",
                "version": "2.0.0",
                "file": str(files["app2"]),
                "links": [
                    "Qt6::Core",
                    "Qt6::Widgets",
                    "Qt6::Network",
                    "corelib",
                    "gui2lib",
                    "Vendorlib::vendorlib",
                ],
                "runtime_deps": ["Dynlib::dynlib", "pluginlib"],
            },
            {
                "name": "service",
                "type": "EXECUTABLE",
                "repo": "service",
                "version": "0.9.0",
                "file": str(files["service"]),
                "links": ["sqlite"],
            },
        ],
        "externals": {
            "Vendorlib::vendorlib": {"spdx_document": str(vendor_sbom_file)},
            "Dynlib::dynlib": {"spdx_document": str(dynlib_sbom_file)},
            "Extlib::extlib": {"spdx_document": str(extlib_sbom_file)},
            # 別部署から受領し、製品に同梱する実行ファイル
            # (リンクも LoadLibrary もしない — 製品の直接構成要素)
            "Exttool::exttool": {"spdx_document": str(exttool_sbom_file)},
        },
        "licenses": [
            {
                "id": "LicenseRef-MyCompany-Proprietary",
                "name": "Example Corp Proprietary License",
                "text": (
                    "Proprietary software of Example Corp.\n"
                    "All rights reserved. Redistribution prohibited."
                ),
            }
        ],
        "products": [
            {
                "name": "product-app1",
                "version": "1.0.0",
                "root_targets": ["app1", "Exttool::exttool"],
            },
            {"name": "product-app2", "version": "1.0.0", "root_targets": ["app2"]},
            {"name": "product-service", "version": "1.0.0", "root_targets": ["service"]},
        ],
    }


@pytest.fixture
def out_dir(tmp_path):
    return tmp_path / "sbom-out"


@pytest.fixture
def generated(manifest, out_dir):
    generate_sboms(manifest, out_dir)
    return out_dir


def load_doc(out_dir: Path, name: str) -> dict:
    return json.loads((out_dir / name).read_text(encoding="utf-8"))


def relationships_of(doc: dict, rel_type: str) -> list[tuple[str, str]]:
    return [
        (r["spdxElementId"], r["relatedSpdxElement"])
        for r in doc.get("relationships", [])
        if r["relationshipType"] == rel_type
    ]


def external_refs_of(doc: dict) -> dict[str, dict]:
    return {r["externalDocumentId"]: r for r in doc.get("externalDocumentRefs", [])}


def package_by_id(doc: dict, spdx_id: str) -> dict:
    for p in doc.get("packages", []):
        if p["SPDXID"] == spdx_id:
            return p
    raise AssertionError(f"package {spdx_id} not found")


class TestRepoDocuments:
    def test_one_document_per_repo_with_artifacts(self, generated):
        # 成果物 (EXE/DLL) を持つリポジトリのみドキュメントが生成される
        names = {p.name for p in generated.glob("*.spdx.json")}
        for expected in [
            "corelib-1.2.0.spdx.json",
            "gui1lib-2.0.1.spdx.json",
            "gui2lib-2.1.0.spdx.json",
            "app1-1.0.0.spdx.json",
            "app2-2.0.0.spdx.json",
            "service-0.9.0.spdx.json",
        ]:
            assert expected in names
        # STATIC ライブラリだけの sqlite リポジトリは成果物ではない → ドキュメントなし
        assert not any(n.startswith("sqlite-") for n in names)

    def test_document_header(self, generated):
        doc = load_doc(generated, "corelib-1.2.0.spdx.json")
        assert doc["spdxVersion"] == "SPDX-2.3"
        assert doc["dataLicense"] == "CC0-1.0"
        assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
        assert doc["documentNamespace"].startswith(
            "https://sbom.example.com/spdxdocs/corelib-1.2.0"
        )

    def test_artifact_package_checksums_and_metadata(self, generated, manifest):
        doc = load_doc(generated, "corelib-1.2.0.spdx.json")
        pkg = package_by_id(doc, "SPDXRef-Package-corelib")
        assert pkg["versionInfo"] == "1.2.0"
        assert pkg["supplier"] == "Organization: Example Corp"
        assert pkg["filesAnalyzed"] is False

        target = next(t for t in manifest["targets"] if t["name"] == "corelib")
        checksums = {c["algorithm"]: c["checksumValue"] for c in pkg["checksums"]}
        assert checksums["SHA256"] == sha256_of(Path(target["file"]))
        assert checksums["SHA1"] == sha1_of(Path(target["file"]))

    def test_document_describes_artifact(self, generated):
        doc = load_doc(generated, "app1-1.0.0.spdx.json")
        describes = relationships_of(doc, "DESCRIBES")
        assert ("SPDXRef-DOCUMENT", "SPDXRef-Package-app1") in describes


class TestQtRelations:
    def test_dynamic_link_to_qt_module_via_external_ref(self, generated, qt_sbom_dir):
        doc = load_doc(generated, "corelib-1.2.0.spdx.json")

        refs = external_refs_of(doc)
        assert "DocumentRef-qtbase" in refs
        ref = refs["DocumentRef-qtbase"]
        assert ref["spdxDocument"].startswith("https://qt.io/spdxdocs/qtbase-fixture")
        assert ref["checksum"]["algorithm"] == "SHA1"
        # Qt も両形式を同梱するので JSON 版は Qt の .spdx.json を指す
        assert ref["checksum"]["checksumValue"] == sha1_of(
            qt_sbom_dir / "qtbase-6.11.1.spdx.json"
        )

        links = relationships_of(doc, "DYNAMIC_LINK")
        assert (
            "SPDXRef-Package-corelib",
            "DocumentRef-qtbase:SPDXRef-Package-qtbase-qt-module-Core-abc123def456",
        ) in links

    def test_core5compat_references_qt5compat_document(self, generated, qt_sbom_dir):
        # gui2lib は qtbase と qt5compat の 2 つの Qt ドキュメントを参照する
        doc = load_doc(generated, "gui2lib-2.1.0.spdx.json")

        refs = external_refs_of(doc)
        assert "DocumentRef-qtbase" in refs
        assert "DocumentRef-qt5compat" in refs
        assert refs["DocumentRef-qt5compat"]["checksum"]["checksumValue"] == sha1_of(
            qt_sbom_dir / "qt5compat-6.11.1.spdx.json"
        )

        links = relationships_of(doc, "DYNAMIC_LINK")
        assert (
            "SPDXRef-Package-gui2lib",
            "DocumentRef-qt5compat:SPDXRef-Package-qt5compat-qt-module-Core5Compat-fedcba987654",
        ) in links

    def test_service_has_no_qt_references(self, generated):
        doc = load_doc(generated, "service-0.9.0.spdx.json")
        assert external_refs_of(doc) == {}
        assert relationships_of(doc, "DYNAMIC_LINK") == []


class TestStaticLink:
    def test_sqlite_embedded_as_package_with_static_link(self, generated):
        # 静的リンクされる SQLite は独立成果物ではなく、リンク元ドキュメントに
        # Package として埋め込まれ STATIC_LINK が張られる
        for doc_name, artifact in [
            ("corelib-1.2.0.spdx.json", "SPDXRef-Package-corelib"),
            ("service-0.9.0.spdx.json", "SPDXRef-Package-service"),
        ]:
            doc = load_doc(generated, doc_name)
            pkg = package_by_id(doc, "SPDXRef-Package-SQLite")
            assert pkg["versionInfo"] == "3.53.3"
            assert pkg["licenseDeclared"] == "blessing"
            assert pkg["supplier"] == "Organization: SQLite Consortium"
            purls = [
                r["referenceLocator"]
                for r in pkg.get("externalRefs", [])
                if r["referenceType"] == "purl"
            ]
            assert purls == ["pkg:generic/sqlite@3.53.3"]

            cpes = [
                r
                for r in pkg.get("externalRefs", [])
                if r["referenceType"] == "cpe23Type"
            ]
            assert cpes == [
                {
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type",
                    "referenceLocator": "cpe:2.3:a:sqlite:sqlite:3.53.3:*:*:*:*:*:*:*",
                }
            ]

            links = relationships_of(doc, "STATIC_LINK")
            assert (artifact, "SPDXRef-Package-SQLite") in links


class TestCrossRepoRelations:
    def test_app1_references_corelib_document(self, generated):
        # リポジトリ間の依存: app1 → corelib は生成済み corelib ドキュメントへの
        # ExternalDocumentRef + DYNAMIC_LINK になる
        doc = load_doc(generated, "app1-1.0.0.spdx.json")

        refs = external_refs_of(doc)
        assert "DocumentRef-corelib" in refs
        corelib_doc = load_doc(generated, "corelib-1.2.0.spdx.json")
        assert refs["DocumentRef-corelib"]["spdxDocument"] == corelib_doc["documentNamespace"]
        # SHA1 は生成された corelib ドキュメントファイル自体に対して計算される
        assert refs["DocumentRef-corelib"]["checksum"]["checksumValue"] == sha1_of(
            generated / "corelib-1.2.0.spdx.json"
        )

        links = relationships_of(doc, "DYNAMIC_LINK")
        assert (
            "SPDXRef-Package-app1",
            "DocumentRef-corelib:SPDXRef-Package-corelib",
        ) in links


class TestVendorRelations:
    def test_app1_references_received_vendor_sbom(self, generated, vendor_sbom_file):
        doc = load_doc(generated, "app1-1.0.0.spdx.json")

        refs = external_refs_of(doc)
        assert "DocumentRef-vendorlib" in refs
        ref = refs["DocumentRef-vendorlib"]
        assert ref["spdxDocument"] == (
            "https://vendor.example.org/spdxdocs/"
            "vendorlib-1.2.3-11111111-2222-3333-4444-555555555555"
        )
        assert ref["checksum"]["checksumValue"] == sha1_of(vendor_sbom_file)

        # 参照先 SPDXID は受領 SBOM の documentDescribes から自動取得される
        links = relationships_of(doc, "DYNAMIC_LINK")
        assert (
            "SPDXRef-Package-app1",
            "DocumentRef-vendorlib:SPDXRef-Package-vendorlib",
        ) in links


class TestTagValueReceivedSbom:
    """受領 SBOM がタグバリュー形式 (.spdx) の場合も JSON と同じように扱える。

    他社から受領する SBOM は JSON (.spdx.json) とは限らず、Qt 同梱 SBOM の
    ようにタグバリューだけのこともある。形式は拡張子ではなく中身で判別する。
    """

    def test_json_document_references_tag_value_received_sbom(
        self, generated, extlib_sbom_file
    ):
        doc = load_doc(generated, "gui1lib-2.0.1.spdx.json")

        refs = external_refs_of(doc)
        assert "DocumentRef-extlib" in refs
        ref = refs["DocumentRef-extlib"]
        assert ref["spdxDocument"] == (
            "https://extvendor.example.net/spdxdocs/"
            "extlib-3.1.0-66666666-7777-8888-9999-aaaaaaaaaaaa"
        )
        assert ref["checksum"]["checksumValue"] == sha1_of(extlib_sbom_file)

    def test_root_package_resolved_from_describes_relationship(self, generated):
        # タグバリューには documentDescribes 配列が無いので
        # "Relationship: SPDXRef-DOCUMENT DESCRIBES ..." から解決する
        # (先頭の Package は同梱の zlib であってルートではない)
        doc = load_doc(generated, "gui1lib-2.0.1.spdx.json")
        links = relationships_of(doc, "DYNAMIC_LINK")
        assert (
            "SPDXRef-Package-gui1lib",
            "DocumentRef-extlib:SPDXRef-Package-extlib",
        ) in links

    def test_text_block_contents_are_not_parsed_as_tags(self, generated):
        # <text> ブロック内にタグに見える行があっても解析対象にしない
        doc = load_doc(generated, "gui1lib-2.0.1.spdx.json")
        refs = external_refs_of(doc)
        assert "DocumentRef-not-a-package" not in refs
        assert all(
            "must-not-be-parsed" not in ref["spdxDocument"] for ref in refs.values()
        )

    def test_received_tag_value_sbom_ref_identical_in_both_formats(
        self, generated, extlib_sbom_file
    ):
        # 受領 SBOM はタグバリュー 1 ファイルしかない → 両形式で同じ SHA1
        tv_refs = tag_value_external_refs(generated / "gui1lib-2.0.1.spdx")
        json_refs = external_refs_of(load_doc(generated, "gui1lib-2.0.1.spdx.json"))
        assert tv_refs["DocumentRef-extlib"][1] == sha1_of(extlib_sbom_file)
        assert (
            json_refs["DocumentRef-extlib"]["checksum"]["checksumValue"]
            == sha1_of(extlib_sbom_file)
        )
        assert (
            tv_refs["DocumentRef-extlib"][0]
            == json_refs["DocumentRef-extlib"]["spdxDocument"]
        )

    def test_product_document_includes_tag_value_received_sbom(self, generated):
        doc = load_doc(generated, "product-app1-1.0.0.spdx.json")
        refs = external_refs_of(doc)
        assert "DocumentRef-extlib" in refs
        depends = relationships_of(doc, "DEPENDS_ON")
        assert (
            "SPDXRef-Package-product-app1",
            "DocumentRef-extlib:SPDXRef-Package-extlib",
        ) in depends


class TestRuntimeDependencies:
    """LoadLibrary 等で実行時に動的ロードされる受領ライブラリ (DLL + ヘッダのみ
    受領・.lib 無し) はリンクグラフに現れないため、manifest の runtime_deps で
    明示宣言される。受領 SBOM への ExternalDocumentRef + DYNAMIC_LINK を張り、
    リンク時依存と区別できるよう Relationship に comment を付ける。"""

    def test_app2_references_runtime_loaded_dynlib(self, generated, dynlib_sbom_file):
        doc = load_doc(generated, "app2-2.0.0.spdx.json")

        refs = external_refs_of(doc)
        assert "DocumentRef-dynlib" in refs
        ref = refs["DocumentRef-dynlib"]
        assert ref["spdxDocument"] == (
            "https://dynvendor.example.net/spdxdocs/"
            "dynlib-0.5.0-66666666-7777-8888-9999-aaaaaaaaaaaa"
        )
        assert ref["checksum"]["checksumValue"] == sha1_of(dynlib_sbom_file)

    def test_runtime_dep_is_dynamic_link_with_comment(self, generated):
        doc = load_doc(generated, "app2-2.0.0.spdx.json")
        rels = [
            r
            for r in doc["relationships"]
            if r["relatedSpdxElement"] == "DocumentRef-dynlib:SPDXRef-Package-dynlib"
        ]
        assert len(rels) == 1
        rel = rels[0]
        assert rel["spdxElementId"] == "SPDXRef-Package-app2"
        assert rel["relationshipType"] == "DYNAMIC_LINK"
        # リンク時依存との区別は RelationshipComment で表現する
        assert "LoadLibrary" in rel["comment"]

    def test_linked_deps_have_no_comment(self, generated):
        # 従来のリンク時依存 (vendorlib) には comment を付けない
        doc = load_doc(generated, "app2-2.0.0.spdx.json")
        rels = [
            r
            for r in doc["relationships"]
            if r["relatedSpdxElement"]
            == "DocumentRef-vendorlib:SPDXRef-Package-vendorlib"
        ]
        assert len(rels) == 1
        assert "comment" not in rels[0]

    def test_only_declaring_target_references_dynlib(self, generated):
        for doc_name in ["app1-1.0.0.spdx.json", "corelib-1.2.0.spdx.json"]:
            refs = external_refs_of(load_doc(generated, doc_name))
            assert "DocumentRef-dynlib" not in refs, doc_name

    def test_product_closure_includes_runtime_deps(self, generated, dynlib_sbom_file):
        # 製品 SBOM の推移的閉包にも runtime_deps が含まれる
        doc = load_doc(generated, "product-app2-1.0.0.spdx.json")
        refs = external_refs_of(doc)
        assert "DocumentRef-dynlib" in refs
        assert refs["DocumentRef-dynlib"]["checksum"]["checksumValue"] == sha1_of(
            dynlib_sbom_file
        )
        depends = relationships_of(doc, "DEPENDS_ON")
        assert (
            "SPDXRef-Package-product-app2",
            "DocumentRef-dynlib:SPDXRef-Package-dynlib",
        ) in depends

        # app2 を含まない製品には現れない
        refs_app1 = external_refs_of(load_doc(generated, "product-app1-1.0.0.spdx.json"))
        assert "DocumentRef-dynlib" not in refs_app1

    def test_unknown_runtime_dep_is_an_error(self, manifest, tmp_path):
        app2 = next(t for t in manifest["targets"] if t["name"] == "app2")
        app2["runtime_deps"] = ["Dynlib::dynlib", "Nonexistent::lib"]
        with pytest.raises(ValueError, match="Nonexistent::lib"):
            generate_sboms(manifest, tmp_path / "out")


class TestSelfBuiltRuntimeDependencies:
    """自前ビルドの DLL (sbom_add_target で登録される成果物) を LoadLibrary で
    実行時ロードするケース。受領 SBOM は無く、依存先の SBOM は本ツール自身が
    生成するリポジトリドキュメント — そこへの ExternalDocumentRef + DYNAMIC_LINK
    (RelationshipComment 付き) になる。同一リポジトリ内ならドキュメント内の
    DYNAMIC_LINK になる。"""

    def test_plugin_repo_document_is_generated(self, generated):
        # 自前ビルドの plugin DLL は通常の成果物としてドキュメントを持つ
        names = {p.name for p in generated.glob("*.spdx.json")}
        assert "pluginlib-0.3.0.spdx.json" in names

    def test_app2_references_self_built_plugin_document(self, generated):
        # runtime_deps の自前ターゲットは、生成済みリポジトリドキュメントへの
        # ExternalDocumentRef になる (SHA1 は生成されたファイル自体に対して計算 —
        # repo 名が辞書順で後でも依存先が先に生成されている必要がある)
        doc = load_doc(generated, "app2-2.0.0.spdx.json")
        refs = external_refs_of(doc)
        assert "DocumentRef-pluginlib" in refs
        plugin_doc = load_doc(generated, "pluginlib-0.3.0.spdx.json")
        ref = refs["DocumentRef-pluginlib"]
        assert ref["spdxDocument"] == plugin_doc["documentNamespace"]
        assert ref["checksum"]["checksumValue"] == sha1_of(
            generated / "pluginlib-0.3.0.spdx.json"
        )

    def test_self_built_runtime_dep_is_dynamic_link_with_comment(self, generated):
        doc = load_doc(generated, "app2-2.0.0.spdx.json")
        rels = [
            r
            for r in doc["relationships"]
            if r["relatedSpdxElement"]
            == "DocumentRef-pluginlib:SPDXRef-Package-pluginlib"
        ]
        assert len(rels) == 1
        rel = rels[0]
        assert rel["spdxElementId"] == "SPDXRef-Package-app2"
        assert rel["relationshipType"] == "DYNAMIC_LINK"
        # リンク時依存との区別は受領ライブラリのときと同じ RelationshipComment
        assert "LoadLibrary" in rel["comment"]

    def test_same_repo_runtime_dep_is_internal_dynamic_link(self, manifest, tmp_path):
        # 同一リポジトリ内の DLL を実行時ロードする場合は ExternalDocumentRef
        # ではなくドキュメント内 DYNAMIC_LINK (comment 付き) になる
        bin_dir = Path(manifest["targets"][1]["file"]).parent
        helper = make_fake_binary(bin_dir, "app2helper.dll")
        manifest["targets"].append(
            {
                "name": "app2helper",
                "type": "SHARED_LIBRARY",
                "repo": "app2",
                "version": "2.0.0",
                "file": str(helper),
                "links": [],
            }
        )
        app2 = next(t for t in manifest["targets"] if t["name"] == "app2")
        app2["runtime_deps"] = app2["runtime_deps"] + ["app2helper"]
        out = tmp_path / "out-samerepo"
        generate_sboms(manifest, out)

        doc = load_doc(out, "app2-2.0.0.spdx.json")
        assert "DocumentRef-app2helper" not in external_refs_of(doc)
        rels = [
            r
            for r in doc["relationships"]
            if r["relatedSpdxElement"] == "SPDXRef-Package-app2helper"
            and r["spdxElementId"] == "SPDXRef-Package-app2"
        ]
        assert len(rels) == 1
        assert rels[0]["relationshipType"] == "DYNAMIC_LINK"
        assert "LoadLibrary" in rels[0]["comment"]

    def test_product_closure_includes_self_built_runtime_dep(self, generated):
        # 製品 SBOM の推移的閉包にも自前ビルドの実行時ロード先が含まれる
        doc = load_doc(generated, "product-app2-1.0.0.spdx.json")
        refs = external_refs_of(doc)
        assert "DocumentRef-pluginlib" in refs
        assert refs["DocumentRef-pluginlib"]["checksum"]["checksumValue"] == sha1_of(
            generated / "pluginlib-0.3.0.spdx.json"
        )
        depends = relationships_of(doc, "DEPENDS_ON")
        assert (
            "SPDXRef-Package-product-app2",
            "DocumentRef-pluginlib:SPDXRef-Package-pluginlib",
        ) in depends

        # 宣言していない製品には現れない
        refs_app1 = external_refs_of(load_doc(generated, "product-app1-1.0.0.spdx.json"))
        assert "DocumentRef-pluginlib" not in refs_app1

    def test_static_library_runtime_dep_is_an_error(self, manifest, tmp_path):
        # STATIC ライブラリは実行時ロードできない — 宣言ミスとして弾く
        app2 = next(t for t in manifest["targets"] if t["name"] == "app2")
        app2["runtime_deps"] = app2["runtime_deps"] + ["sqlite"]
        with pytest.raises(ValueError, match="sqlite"):
            generate_sboms(manifest, tmp_path / "out")


class TestProductDocuments:
    def test_product_app1_bundles_component_documents(self, generated, vendor_sbom_file):
        doc = load_doc(generated, "product-app1-1.0.0.spdx.json")

        # 製品パッケージが存在し、DOCUMENT が DESCRIBES する
        pkg = package_by_id(doc, "SPDXRef-Package-product-app1")
        assert pkg["versionInfo"] == "1.0.0"
        assert ("SPDXRef-DOCUMENT", "SPDXRef-Package-product-app1") in relationships_of(
            doc, "DESCRIBES"
        )

        # 構成要素 (推移的閉包): app1, corelib, gui1lib, vendorlib
        refs = external_refs_of(doc)
        for expected in [
            "DocumentRef-app1",
            "DocumentRef-corelib",
            "DocumentRef-gui1lib",
            "DocumentRef-vendorlib",
        ]:
            assert expected in refs, f"{expected} missing in product-app1"
        # app2 の構成要素は含まれない
        assert "DocumentRef-gui2lib" not in refs
        assert "DocumentRef-app2" not in refs

        # ROOT_TARGETS に直接並べた構成要素は CONTAINS (製品が同梱している)
        contains = relationships_of(doc, "CONTAINS")
        assert (
            "SPDXRef-Package-product-app1",
            "DocumentRef-app1:SPDXRef-Package-app1",
        ) in contains

        # 閉包で辿った依存は DEPENDS_ON のまま
        depends = relationships_of(doc, "DEPENDS_ON")
        assert (
            "SPDXRef-Package-product-app1",
            "DocumentRef-corelib:SPDXRef-Package-corelib",
        ) in depends
        assert (
            "SPDXRef-Package-product-app1",
            "DocumentRef-vendorlib:SPDXRef-Package-vendorlib",
        ) in depends

    def test_product_service_is_minimal(self, generated):
        doc = load_doc(generated, "product-service-1.0.0.spdx.json")
        refs = external_refs_of(doc)
        assert set(refs) == {"DocumentRef-service"}


class TestBundledReceivedComponents:
    """別部署 / 他社から受領し、製品に同梱する実行ファイル。

    リンクもされず LoadLibrary もされない (製品パッケージに同梱するだけ) ため
    リンクグラフには一切現れない。IMPORTED ターゲットに SBOM_SPDX_DOCUMENT を
    紐付け、sbom_add_product の ROOT_TARGETS に直接並べて宣言する。
    """

    def test_received_root_is_referenced(self, generated, exttool_sbom_file):
        doc = load_doc(generated, "product-app1-1.0.0.spdx.json")
        refs = external_refs_of(doc)
        assert "DocumentRef-exttool" in refs
        ref = refs["DocumentRef-exttool"]
        assert ref["spdxDocument"] == (
            "https://sbom.example.com/spdxdocs/tools-division/"
            "exttool-1.0.0-bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
        )
        assert ref["checksum"]["checksumValue"] == sha1_of(exttool_sbom_file)

    def test_received_root_uses_contains(self, generated):
        # 同梱物なので DEPENDS_ON ではなく CONTAINS
        doc = load_doc(generated, "product-app1-1.0.0.spdx.json")
        assert (
            "SPDXRef-Package-product-app1",
            "DocumentRef-exttool:SPDXRef-Package-exttool",
        ) in relationships_of(doc, "CONTAINS")
        assert (
            "SPDXRef-Package-product-app1",
            "DocumentRef-exttool:SPDXRef-Package-exttool",
        ) not in relationships_of(doc, "DEPENDS_ON")

    def test_received_root_in_tag_value_document(self, generated, exttool_sbom_file):
        # タグバリュー版も同じ受領ファイル (1 ファイルしか受領しない) を指す
        text = (generated / "product-app1-1.0.0.spdx").read_text(encoding="utf-8")
        assert f"SHA1: {sha1_of(exttool_sbom_file)}" in text
        assert (
            "Relationship: SPDXRef-Package-product-app1 CONTAINS "
            "DocumentRef-exttool:SPDXRef-Package-exttool" in text.splitlines()
        )

    def test_not_bundled_into_other_products(self, generated):
        # 宣言していない製品には現れない
        for doc_name in [
            "product-app2-1.0.0.spdx.json",
            "product-service-1.0.0.spdx.json",
        ]:
            refs = external_refs_of(load_doc(generated, doc_name))
            assert "DocumentRef-exttool" not in refs, doc_name

    def test_repo_documents_untouched(self, generated):
        # 製品の構成要素であってリポジトリ成果物の依存ではない
        refs = external_refs_of(load_doc(generated, "app1-1.0.0.spdx.json"))
        assert "DocumentRef-exttool" not in refs

    def test_unresolvable_root_target_raises(self, manifest, tmp_path):
        # externals にも targets にも無い root は黙って消さずエラーにする
        # (IMPORTED ターゲットのスコープ漏れで実際に起きる)
        manifest["products"][0]["root_targets"] = ["app1", "Missing::tool"]
        with pytest.raises(ValueError) as excinfo:
            generate_sboms(manifest, tmp_path / "out")
        message = str(excinfo.value)
        assert "product-app1" in message
        assert "Missing::tool" in message
        assert "IMPORTED GLOBAL" in message


class TestLicenseAndCopyright:
    def test_artifact_license_and_copyright_from_manifest(self, generated):
        doc = load_doc(generated, "corelib-1.2.0.spdx.json")
        pkg = package_by_id(doc, "SPDXRef-Package-corelib")
        assert pkg["licenseDeclared"] == "LicenseRef-MyCompany-Proprietary"
        assert pkg["licenseConcluded"] == "LicenseRef-MyCompany-Proprietary"
        assert pkg["copyrightText"] == "Copyright (c) 2026 Example Corp"

    def test_defaults_are_noassertion(self, generated):
        doc = load_doc(generated, "gui1lib-2.0.1.spdx.json")
        pkg = package_by_id(doc, "SPDXRef-Package-gui1lib")
        assert pkg["licenseDeclared"] == "NOASSERTION"
        assert pkg["licenseConcluded"] == "NOASSERTION"
        assert pkg["copyrightText"] == "NOASSERTION"

    def test_custom_license_definition_embedded_where_referenced(self, generated):
        # LicenseRef- を使うドキュメントには hasExtractedLicensingInfos で
        # 定義が埋め込まれる (SPDX 2.3 の要求)
        doc = load_doc(generated, "corelib-1.2.0.spdx.json")
        infos = {
            i["licenseId"]: i for i in doc.get("hasExtractedLicensingInfos", [])
        }
        assert "LicenseRef-MyCompany-Proprietary" in infos
        info = infos["LicenseRef-MyCompany-Proprietary"]
        assert info["name"] == "Example Corp Proprietary License"
        assert "Proprietary software of Example Corp." in info["extractedText"]

    def test_custom_license_not_embedded_where_unreferenced(self, generated):
        # LicenseRef-MyCompany-Proprietary を参照しないドキュメントには定義を入れない
        doc = load_doc(generated, "gui1lib-2.0.1.spdx.json")
        infos = doc.get("hasExtractedLicensingInfos", [])
        assert all(
            i["licenseId"] != "LicenseRef-MyCompany-Proprietary" for i in infos
        )


class TestPrimaryPackagePurpose:
    """PrimaryPackagePurpose: パッケージの主用途 (SPDX 2.3 7.24)。

    Qt 同梱 SBOM が実行ファイル (qt-tool) に APPLICATION、モジュール /
    プラグイン / 3rdparty に LIBRARY を付けているのに合わせ、本ツールも
    ターゲット種別から導出して出力する。
    """

    def test_executable_is_application(self, generated):
        for doc_name, pkg_id in [
            ("app1-1.0.0.spdx.json", "SPDXRef-Package-app1"),
            ("app2-2.0.0.spdx.json", "SPDXRef-Package-app2"),
            ("service-0.9.0.spdx.json", "SPDXRef-Package-service"),
        ]:
            pkg = package_by_id(load_doc(generated, doc_name), pkg_id)
            assert pkg["primaryPackagePurpose"] == "APPLICATION", doc_name

    def test_shared_library_is_library(self, generated):
        for doc_name, pkg_id in [
            ("corelib-1.2.0.spdx.json", "SPDXRef-Package-corelib"),
            ("gui1lib-2.0.1.spdx.json", "SPDXRef-Package-gui1lib"),
            ("pluginlib-0.3.0.spdx.json", "SPDXRef-Package-pluginlib"),
        ]:
            pkg = package_by_id(load_doc(generated, doc_name), pkg_id)
            assert pkg["primaryPackagePurpose"] == "LIBRARY", doc_name

    def test_module_library_is_library(self, manifest, tmp_path):
        # MODULE_LIBRARY (Qt プラグイン相当の LoadLibrary 前提 DLL) も LIBRARY
        plugin = next(t for t in manifest["targets"] if t["name"] == "pluginlib")
        plugin["type"] = "MODULE_LIBRARY"
        out = tmp_path / "out-module"
        generate_sboms(manifest, out)
        pkg = package_by_id(
            load_doc(out, "pluginlib-0.3.0.spdx.json"), "SPDXRef-Package-pluginlib"
        )
        assert pkg["primaryPackagePurpose"] == "LIBRARY"

    def test_embedded_static_library_is_library(self, generated):
        # 静的リンクで埋め込まれる OSS (SQLite) の Package も LIBRARY
        pkg = package_by_id(
            load_doc(generated, "corelib-1.2.0.spdx.json"), "SPDXRef-Package-SQLite"
        )
        assert pkg["primaryPackagePurpose"] == "LIBRARY"

    def test_product_package_is_application(self, generated):
        # 製品 (用途による組み合わせ) はルート実行ファイルを束ねた成果物 = APPLICATION
        pkg = package_by_id(
            load_doc(generated, "product-app1-1.0.0.spdx.json"),
            "SPDXRef-Package-product-app1",
        )
        assert pkg["primaryPackagePurpose"] == "APPLICATION"

    def test_purpose_in_tag_value(self, generated):
        app = (generated / "app1-1.0.0.spdx").read_text(encoding="utf-8")
        assert "PrimaryPackagePurpose: APPLICATION" in app.splitlines()
        core = (generated / "corelib-1.2.0.spdx").read_text(encoding="utf-8")
        assert core.splitlines().count("PrimaryPackagePurpose: LIBRARY") == 2


def purls_of(pkg: dict) -> list[str]:
    return [
        r["referenceLocator"]
        for r in pkg.get("externalRefs", [])
        if r["referenceCategory"] == "PACKAGE_MANAGER" and r["referenceType"] == "purl"
    ]


class TestArtifactPurl:
    """自社成果物 (EXE/DLL) と製品パッケージの purl (externalRefs)。

    sbom_add_target / sbom_add_product の PURL で明示指定でき、未指定でも
    sbom_finalize の PURL_NAMESPACE があれば pkg:generic/<ns>/<name>@<version>
    を自動生成する。どちらも無ければ purl は出さない (従来互換)。
    """

    @staticmethod
    def target(manifest: dict, name: str) -> dict:
        return next(t for t in manifest["targets"] if t["name"] == name)

    @staticmethod
    def product(manifest: dict, name: str) -> dict:
        return next(p for p in manifest["products"] if p["name"] == name)

    def test_explicit_target_purl(self, manifest, tmp_path):
        self.target(manifest, "app1")["purl"] = "pkg:generic/example/app1@1.0.0?os=windows"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        pkg = package_by_id(load_doc(out, "app1-1.0.0.spdx.json"), "SPDXRef-Package-app1")
        assert purls_of(pkg) == ["pkg:generic/example/app1@1.0.0?os=windows"]

    def test_auto_purl_from_namespace(self, manifest, tmp_path):
        manifest["purl_namespace"] = "example-corp"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        for doc_name, name, version in [
            ("app1-1.0.0.spdx.json", "app1", "1.0.0"),
            ("corelib-1.2.0.spdx.json", "corelib", "1.2.0"),
        ]:
            pkg = package_by_id(load_doc(out, doc_name), f"SPDXRef-Package-{name}")
            assert purls_of(pkg) == [f"pkg:generic/example-corp/{name}@{version}"]

    def test_explicit_overrides_auto(self, manifest, tmp_path):
        manifest["purl_namespace"] = "example-corp"
        self.target(manifest, "app1")["purl"] = "pkg:generic/other/app1x@9"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        pkg = package_by_id(load_doc(out, "app1-1.0.0.spdx.json"), "SPDXRef-Package-app1")
        assert purls_of(pkg) == ["pkg:generic/other/app1x@9"]

    def test_no_purl_without_namespace_or_explicit(self, generated):
        # 従来互換: 成果物・製品パッケージには externalRefs を出さない
        pkg = package_by_id(
            load_doc(generated, "app1-1.0.0.spdx.json"), "SPDXRef-Package-app1"
        )
        assert "externalRefs" not in pkg
        prod = package_by_id(
            load_doc(generated, "product-app1-1.0.0.spdx.json"),
            "SPDXRef-Package-product-app1",
        )
        assert "externalRefs" not in prod

    def test_static_describe_purl_unchanged_with_namespace(self, manifest, tmp_path):
        # describe (静的 OSS) の purl は namespace の影響を受けない
        manifest["purl_namespace"] = "example-corp"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        pkg = package_by_id(
            load_doc(out, "corelib-1.2.0.spdx.json"), "SPDXRef-Package-SQLite"
        )
        assert purls_of(pkg) == ["pkg:generic/sqlite@3.53.3"]

    def test_explicit_product_purl(self, manifest, tmp_path):
        self.product(manifest, "product-app1")["purl"] = "pkg:generic/example/product-app1@1.0.0"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        prod = package_by_id(
            load_doc(out, "product-app1-1.0.0.spdx.json"), "SPDXRef-Package-product-app1"
        )
        assert purls_of(prod) == ["pkg:generic/example/product-app1@1.0.0"]

    def test_auto_product_purl(self, manifest, tmp_path):
        manifest["purl_namespace"] = "example-corp"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        prod = package_by_id(
            load_doc(out, "product-service-1.0.0.spdx.json"),
            "SPDXRef-Package-product-service",
        )
        assert purls_of(prod) == ["pkg:generic/example-corp/product-service@1.0.0"]

    def test_auto_purl_percent_encodes_components(self, manifest, tmp_path):
        # purl 仕様: namespace / name / version は percent-encode する
        # (namespace 内の "/" はセグメント区切りとして残す)
        manifest["purl_namespace"] = "Example Corp/apps"
        self.product(manifest, "product-service")["version"] = "1.0+build 5"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        prod = package_by_id(
            load_doc(out, "product-service-1.0+build 5.spdx.json"),
            "SPDXRef-Package-product-service",
        )
        assert purls_of(prod) == [
            "pkg:generic/Example%20Corp/apps/product-service@1.0%2Bbuild%205"
        ]

    def test_auto_purl_omits_empty_version(self, manifest, tmp_path):
        manifest["purl_namespace"] = "example-corp"
        self.target(manifest, "service")["version"] = ""
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        pkg = package_by_id(load_doc(out, "service-.spdx.json"), "SPDXRef-Package-service")
        assert purls_of(pkg) == ["pkg:generic/example-corp/service"]

    def test_invalid_explicit_purl_is_rejected(self, manifest, tmp_path):
        self.target(manifest, "app1")["purl"] = "generic/example/app1"
        with pytest.raises(ValueError, match="purl"):
            generate_sboms(manifest, tmp_path / "out")

    def test_invalid_product_purl_is_rejected(self, manifest, tmp_path):
        self.product(manifest, "product-app1")["purl"] = "pkg:/missing-type"
        with pytest.raises(ValueError, match="purl"):
            generate_sboms(manifest, tmp_path / "out")

    def test_purl_in_tag_value(self, manifest, tmp_path):
        manifest["purl_namespace"] = "example-corp"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        app = (out / "app1-1.0.0.spdx").read_text(encoding="utf-8").splitlines()
        assert "ExternalRef: PACKAGE-MANAGER purl pkg:generic/example-corp/app1@1.0.0" in app
        prod = (out / "product-app1-1.0.0.spdx").read_text(encoding="utf-8").splitlines()
        assert (
            "ExternalRef: PACKAGE-MANAGER purl pkg:generic/example-corp/product-app1@1.0.0"
            in prod
        )

    def test_purl_documents_are_valid_spdx(self, manifest, tmp_path):
        from spdx_tools.spdx.parser.parse_anything import parse_file
        from spdx_tools.spdx.validation.document_validator import (
            validate_full_spdx_document,
        )

        manifest["purl_namespace"] = "example-corp"
        self.target(manifest, "app2")["purl"] = "pkg:generic/example/app2@2.0.0?arch=x64"
        out = tmp_path / "out"
        generate_sboms(manifest, out)
        doc_files = sorted(out.glob("*.spdx.json")) + sorted(out.glob("*.spdx"))
        assert doc_files
        for doc_file in doc_files:
            messages = validate_full_spdx_document(parse_file(str(doc_file)))
            assert messages == [], f"{doc_file.name}: {[str(m) for m in messages]}"


class TestSbomMetadata:
    """2026年版SBOM最小要素: SBOM生成コンテキストと SBOM バージョン。

    SPDX 2.3 には専用フィールドが無いため、creationInfo.comment
    (タグバリューでは CreatorComment) に機械可読な key: value 行で記録する。
    本ツールは CMake のリンクグラフ (ビルド時情報) から生成するため、
    生成コンテキストは常に "build"。
    """

    def test_generation_context_is_build(self, generated):
        for name in ["corelib-1.2.0.spdx.json", "product-app1-1.0.0.spdx.json"]:
            doc = load_doc(generated, name)
            comment = doc["creationInfo"]["comment"]
            assert "SBOM-Generation-Context: build" in comment.splitlines(), name

    def test_initial_sbom_version_is_1_0_0(self, generated):
        # 最小要素: 本要素に従う SBOM のメジャーバージョンは 1。初版は 1.0.0
        for name in ["corelib-1.2.0.spdx.json", "product-app1-1.0.0.spdx.json"]:
            doc = load_doc(generated, name)
            comment = doc["creationInfo"]["comment"]
            assert "SBOM-Version: 1.0.0" in comment.splitlines(), name

    def test_creator_comment_in_tag_value(self, generated):
        text = (generated / "corelib-1.2.0.spdx").read_text(encoding="utf-8")
        assert "CreatorComment:" in text
        assert "SBOM-Version: 1.0.0" in text
        assert "SBOM-Generation-Context: build" in text


class TestSupplierUnknownIsExplicit:
    """2026年版SBOM最小要素: 提供主体が不明な場合はフィールドを省略せず、
    来歴不明であることを明示する (NOASSERTION)"""

    def test_describe_without_supplier_is_noassertion(self, manifest, tmp_path):
        sqlite = next(t for t in manifest["targets"] if t["name"] == "sqlite")
        del sqlite["describe"]["supplier"]
        out = tmp_path / "out-nosupplier"
        generate_sboms(manifest, out)
        pkg = package_by_id(
            load_doc(out, "corelib-1.2.0.spdx.json"), "SPDXRef-Package-SQLite"
        )
        assert pkg["supplier"] == "NOASSERTION"


class TestNamespaceStability:
    def test_same_build_id_gives_same_namespace(self, manifest, tmp_path):
        out1 = tmp_path / "out1"
        out2 = tmp_path / "out2"
        generate_sboms(manifest, out1)
        generate_sboms(manifest, out2)
        ns1 = load_doc(out1, "corelib-1.2.0.spdx.json")["documentNamespace"]
        ns2 = load_doc(out2, "corelib-1.2.0.spdx.json")["documentNamespace"]
        assert ns1 == ns2

    def test_different_build_id_gives_different_namespace(self, manifest, tmp_path):
        out1 = tmp_path / "out1"
        out2 = tmp_path / "out2"
        generate_sboms(manifest, out1)
        manifest["build_id"] = "test-build-2"
        generate_sboms(manifest, out2)
        ns1 = load_doc(out1, "corelib-1.2.0.spdx.json")["documentNamespace"]
        ns2 = load_doc(out2, "corelib-1.2.0.spdx.json")["documentNamespace"]
        assert ns1 != ns2


def tag_value_lines(path: Path) -> list[str]:
    return [
        ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()
    ]


def tag_value_external_refs(path: Path) -> dict[str, tuple[str, str]]:
    """.spdx から {DocumentRef-x: (namespace, sha1)} を取り出す"""
    refs = {}
    for line in tag_value_lines(path):
        if line.startswith("ExternalDocumentRef:"):
            ref_id, namespace, _algo, sha1 = line.split(":", 1)[1].split()
            refs[ref_id] = (namespace, sha1)
    return refs


class TestTagValueOutput:
    def test_tag_value_document_written_alongside_json(self, generated):
        names = {p.name for p in generated.glob("*.spdx")}
        for expected in [
            "corelib-1.2.0.spdx",
            "gui1lib-2.0.1.spdx",
            "gui2lib-2.1.0.spdx",
            "app1-1.0.0.spdx",
            "app2-2.0.0.spdx",
            "service-0.9.0.spdx",
            "product-app1-1.0.0.spdx",
            "product-app2-1.0.0.spdx",
            "product-service-1.0.0.spdx",
        ]:
            assert expected in names

    def test_generate_sboms_returns_both_formats(self, manifest, tmp_path):
        written = {p.name for p in generate_sboms(manifest, tmp_path / "out")}
        assert "corelib-1.2.0.spdx.json" in written
        assert "corelib-1.2.0.spdx" in written

    def test_same_content_as_json_except_ref_checksums(self, generated):
        # タグバリューは同じドキュメントの別表現 — namespace / Package / Relationship
        # は JSON と一致する
        json_doc = load_doc(generated, "app1-1.0.0.spdx.json")
        lines = tag_value_lines(generated / "app1-1.0.0.spdx")
        assert f"DocumentNamespace: {json_doc['documentNamespace']}" in lines
        for pkg in json_doc["packages"]:
            assert f"PackageName: {pkg['name']}" in lines
            assert f"SPDXID: {pkg['SPDXID']}" in lines
        for rel in json_doc["relationships"]:
            assert (
                f"Relationship: {rel['spdxElementId']} "
                f"{rel['relationshipType']} {rel['relatedSpdxElement']}" in lines
            )

    def test_local_refs_point_at_tag_value_files(self, generated):
        # 形式ごとに自己完結: .spdx 内の参照は参照先の .spdx の SHA1
        refs = tag_value_external_refs(generated / "app1-1.0.0.spdx")
        assert refs["DocumentRef-corelib"][1] == sha1_of(
            generated / "corelib-1.2.0.spdx"
        )
        assert refs["DocumentRef-gui1lib"][1] == sha1_of(
            generated / "gui1lib-2.0.1.spdx"
        )
        # JSON 側とは別値 (参照先ファイルが異なるため)
        json_refs = external_refs_of(load_doc(generated, "app1-1.0.0.spdx.json"))
        assert (
            json_refs["DocumentRef-corelib"]["checksum"]["checksumValue"]
            != refs["DocumentRef-corelib"][1]
        )

    def test_product_doc_refs_point_at_tag_value_files(self, generated):
        refs = tag_value_external_refs(generated / "product-app1-1.0.0.spdx")
        assert refs["DocumentRef-app1"][1] == sha1_of(generated / "app1-1.0.0.spdx")
        assert refs["DocumentRef-corelib"][1] == sha1_of(
            generated / "corelib-1.2.0.spdx"
        )

    def test_qt_refs_follow_the_document_format(
        self, generated, qt_sbom_dir
    ):
        # Qt も両形式を同梱する → タグバリュー版は Qt の .spdx を指す
        tv_refs = tag_value_external_refs(generated / "app1-1.0.0.spdx")
        assert tv_refs["DocumentRef-qtbase"][1] == sha1_of(
            qt_sbom_dir / "qtbase-6.11.1.spdx"
        )
        json_refs = external_refs_of(load_doc(generated, "app1-1.0.0.spdx.json"))
        assert json_refs["DocumentRef-qtbase"]["checksum"]["checksumValue"] == sha1_of(
            qt_sbom_dir / "qtbase-6.11.1.spdx.json"
        )
        # 名前空間は同一ドキュメントなので両形式で一致
        assert (
            tv_refs["DocumentRef-qtbase"][0]
            == json_refs["DocumentRef-qtbase"]["spdxDocument"]
        )

    def test_received_sbom_ref_identical_in_both_formats(
        self, generated, vendor_sbom_file
    ):
        # 受領 SBOM は JSON しか存在しない → 両形式で同じ SHA1
        tv_refs = tag_value_external_refs(generated / "app1-1.0.0.spdx")
        json_refs = external_refs_of(load_doc(generated, "app1-1.0.0.spdx.json"))
        assert tv_refs["DocumentRef-vendorlib"][1] == sha1_of(vendor_sbom_file)
        assert (
            json_refs["DocumentRef-vendorlib"]["checksum"]["checksumValue"]
            == sha1_of(vendor_sbom_file)
        )

    def test_runtime_dep_in_tag_value_with_relationship_comment(
        self, generated, dynlib_sbom_file
    ):
        lines = tag_value_lines(generated / "app2-2.0.0.spdx")
        rel_line = (
            "Relationship: SPDXRef-Package-app2 DYNAMIC_LINK "
            "DocumentRef-dynlib:SPDXRef-Package-dynlib"
        )
        assert rel_line in lines
        # RelationshipComment は直後の行に出る (spdx-tools のタグバリュー文法)
        comment_line = lines[lines.index(rel_line) + 1]
        assert comment_line.startswith("RelationshipComment:")
        assert "LoadLibrary" in comment_line
        # 受領 SBOM は JSON しか存在しない → 両形式で同じ SHA1
        tv_refs = tag_value_external_refs(generated / "app2-2.0.0.spdx")
        assert tv_refs["DocumentRef-dynlib"][1] == sha1_of(dynlib_sbom_file)

    def test_self_built_runtime_dep_in_tag_value(self, generated):
        # 自前ビルドの実行時ロード先は両形式あるので、タグバリュー版の参照は
        # 参照先の .spdx を指す (形式ごとに SHA1 連鎖が自己完結)
        lines = tag_value_lines(generated / "app2-2.0.0.spdx")
        rel_line = (
            "Relationship: SPDXRef-Package-app2 DYNAMIC_LINK "
            "DocumentRef-pluginlib:SPDXRef-Package-pluginlib"
        )
        assert rel_line in lines
        comment_line = lines[lines.index(rel_line) + 1]
        assert comment_line.startswith("RelationshipComment:")
        assert "LoadLibrary" in comment_line

        tv_refs = tag_value_external_refs(generated / "app2-2.0.0.spdx")
        assert tv_refs["DocumentRef-pluginlib"][1] == sha1_of(
            generated / "pluginlib-0.3.0.spdx"
        )
        json_refs = external_refs_of(load_doc(generated, "app2-2.0.0.spdx.json"))
        assert json_refs["DocumentRef-pluginlib"]["checksum"][
            "checksumValue"
        ] == sha1_of(generated / "pluginlib-0.3.0.spdx.json")

    def test_custom_license_embedded_in_tag_value(self, generated):
        text = (generated / "corelib-1.2.0.spdx").read_text(encoding="utf-8")
        assert "LicenseID: LicenseRef-MyCompany-Proprietary" in text
        assert "Proprietary software of Example Corp." in text


class TestVerifyCoversBothFormats:
    """verify_sbom.py は JSON / タグバリューの両方の SHA1 連鎖を検査する"""

    def verifier(self, manifest, generated):
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from verify_sbom import Verifier

        return Verifier(manifest, generated)

    def test_freshly_generated_documents_pass(self, manifest, generated):
        assert self.verifier(manifest, generated).run() == 0

    def test_tampered_tag_value_document_is_detected(self, manifest, generated):
        # corelib の .spdx を書き換えると app1/product の .spdx が持つ
        # ExternalDocumentRef SHA1 と合わなくなる
        path = generated / "corelib-1.2.0.spdx"
        path.write_text(
            path.read_text(encoding="utf-8") + "\n## tampered\n", encoding="utf-8"
        )
        assert self.verifier(manifest, generated).run() == 1


def received_sha1s(out_dir: Path, doc_name: str, ref_id: str) -> tuple[str, str]:
    """(JSON 版, タグバリュー版) が記録している参照先 ref_id の SHA1"""
    json_refs = external_refs_of(load_doc(out_dir, f"{doc_name}.spdx.json"))
    tv_refs = tag_value_external_refs(out_dir / f"{doc_name}.spdx")
    assert json_refs[ref_id]["spdxDocument"] == tv_refs[ref_id][0]
    return json_refs[ref_id]["checksum"]["checksumValue"], tv_refs[ref_id][1]


class TestReceivedInBothFormats:
    """受領 SBOM が JSON / タグバリューの両形式で提供された場合、JSON 版は受領
    JSON を、タグバリュー版は受領タグバリューを参照する。"""

    VENDOR = "Vendorlib::vendorlib"

    @pytest.fixture
    def pair(self, tmp_path, vendor_sbom_file, vendor_sbom_tagvalue_file):
        """改変できる受領ファイルの組 (JSON, タグバリュー)"""
        received = tmp_path / "received"
        received.mkdir()
        paths = []
        for source in (vendor_sbom_file, vendor_sbom_tagvalue_file):
            path = received / source.name
            path.write_bytes(source.read_bytes())
            paths.append(path)
        return tuple(paths)

    @pytest.fixture
    def pair_sha1(self, pair):
        return sha1_of(pair[0]), sha1_of(pair[1])

    def declare(self, manifest, *paths):
        manifest["externals"][self.VENDOR] = {"spdx_document": [str(p) for p in paths]}

    def edit(self, path, old, new):
        text = path.read_text(encoding="utf-8")
        assert old in text
        path.write_text(text.replace(old, new), encoding="utf-8")

    @pytest.mark.parametrize("doc_name", ["app1-1.0.0", "product-app1-1.0.0"])
    def test_each_format_references_its_counterpart(
        self, manifest, out_dir, pair, pair_sha1, doc_name
    ):
        self.declare(manifest, *pair)
        generate_sboms(manifest, out_dir)
        assert pair_sha1[0] != pair_sha1[1]
        assert received_sha1s(out_dir, doc_name, "DocumentRef-vendorlib") == pair_sha1

    def test_runtime_dependency(self, manifest, out_dir, pair, pair_sha1):
        app1 = next(t for t in manifest["targets"] if t["name"] == "app1")
        app1["links"].remove(self.VENDOR)
        app1["runtime_deps"] = [self.VENDOR]
        self.declare(manifest, *pair)
        generate_sboms(manifest, out_dir)
        assert (
            received_sha1s(out_dir, "app1-1.0.0", "DocumentRef-vendorlib") == pair_sha1
        )

    def test_declaration_order_does_not_matter(
        self, manifest, out_dir, pair, pair_sha1
    ):
        self.declare(manifest, *reversed(pair))
        generate_sboms(manifest, out_dir)
        assert (
            received_sha1s(out_dir, "app1-1.0.0", "DocumentRef-vendorlib") == pair_sha1
        )

    def test_format_is_detected_from_content(self, manifest, out_dir, pair, pair_sha1):
        json_file = pair[0].rename(pair[0].with_name("a.txt"))
        tagvalue_file = pair[1].rename(pair[1].with_name("b.spdx.json"))
        self.declare(manifest, tagvalue_file, json_file)
        generate_sboms(manifest, out_dir)
        assert (
            received_sha1s(out_dir, "app1-1.0.0", "DocumentRef-vendorlib") == pair_sha1
        )

    @pytest.mark.parametrize("json_first", [True, False])
    def test_separate_externals_of_same_document_are_paired(
        self, manifest, out_dir, pair, pair_sha1, json_first
    ):
        # sbom_add_runtime_dependency(SPDX_DOCUMENTS a.spdx.json a.spdx) の形
        app1 = next(t for t in manifest["targets"] if t["name"] == "app1")
        app1["links"].remove(self.VENDOR)
        first, second = pair if json_first else reversed(pair)
        app1["runtime_deps"] = ["first", "second"]
        del manifest["externals"][self.VENDOR]
        app2 = next(t for t in manifest["targets"] if t["name"] == "app2")
        app2["links"].remove(self.VENDOR)
        manifest["externals"]["first"] = {"spdx_document": str(first)}
        manifest["externals"]["second"] = {"spdx_document": str(second)}
        generate_sboms(manifest, out_dir)
        assert (
            received_sha1s(out_dir, "app1-1.0.0", "DocumentRef-vendorlib") == pair_sha1
        )
        links = relationships_of(
            load_doc(out_dir, "app1-1.0.0.spdx.json"), "DYNAMIC_LINK"
        )
        target = "DocumentRef-vendorlib:SPDXRef-Package-vendorlib"
        assert [b for _, b in links].count(target) == 1

    @pytest.mark.parametrize("index", [0, 1])
    def test_single_file_in_list_is_used_by_both_formats(
        self, manifest, out_dir, pair, pair_sha1, index
    ):
        self.declare(manifest, pair[index])
        generate_sboms(manifest, out_dir)
        assert received_sha1s(out_dir, "app1-1.0.0", "DocumentRef-vendorlib") == (
            pair_sha1[index],
            pair_sha1[index],
        )

    def test_namespace_mismatch_is_an_error(self, manifest, out_dir, pair):
        self.edit(pair[1], "11111111-2222", "99999999-2222")
        self.declare(manifest, *pair)
        with pytest.raises(ValueError, match="(?s)documentNamespace.*99999999-2222"):
            generate_sboms(manifest, out_dir)

    @pytest.mark.parametrize("json_first", [True, False])
    def test_namespace_mismatch_in_separate_externals_is_an_error(
        self, manifest, out_dir, pair, json_first
    ):
        # 同じ文書から同名の別ドキュメントを参照すると DocumentRef が衝突する
        self.edit(pair[1], "11111111-2222", "99999999-2222")
        app2 = next(t for t in manifest["targets"] if t["name"] == "app2")
        first, second = pair if json_first else reversed(pair)
        app2["links"].remove(self.VENDOR)
        app2["runtime_deps"] = ["first", "second"]
        manifest["externals"]["first"] = {"spdx_document": str(first)}
        manifest["externals"]["second"] = {"spdx_document": str(second)}
        with pytest.raises(ValueError, match="DocumentRef-vendorlib.*app2-2.0.0"):
            generate_sboms(manifest, out_dir)

    def test_same_named_documents_in_unrelated_products_are_allowed(
        self, manifest, out_dir, pair
    ):
        # app1 と app2 が同名ライブラリの別バージョンを使う構成は正当
        self.edit(pair[1], "11111111-2222", "99999999-2222")
        app2 = next(t for t in manifest["targets"] if t["name"] == "app2")
        app2["links"].remove(self.VENDOR)
        app2["links"].append("other")
        manifest["externals"]["other"] = {"spdx_document": str(pair[1])}
        generate_sboms(manifest, out_dir)
        assert received_sha1s(out_dir, "app2-2.0.0", "DocumentRef-vendorlib") == (
            sha1_of(pair[1]),
            sha1_of(pair[1]),
        )

    def test_root_package_mismatch_is_an_error(self, manifest, out_dir, pair):
        self.edit(pair[1], "SPDXRef-Package-vendorlib", "SPDXRef-Package-other")
        self.declare(manifest, *pair)
        with pytest.raises(ValueError, match="root package.*SPDXRef-Package-vendorlib"):
            generate_sboms(manifest, out_dir)

    def test_order_of_multiple_roots_may_differ(
        self, manifest, out_dir, pair
    ):
        doc = json.loads(pair[0].read_text(encoding="utf-8"))
        extra = "SPDXRef-Package-extra"
        doc["packages"].append({**doc["packages"][0], "name": "extra", "SPDXID": extra})
        doc["documentDescribes"].append(extra)
        pair[0].write_text(json.dumps(doc), encoding="utf-8")
        describes = "Relationship: SPDXRef-DOCUMENT DESCRIBES "
        self.edit(pair[1], describes, f"{describes}{extra}\n{describes}")
        self.declare(manifest, *pair)
        generate_sboms(manifest, out_dir)
        links = relationships_of(
            load_doc(out_dir, "app1-1.0.0.spdx.json"), "DYNAMIC_LINK"
        )
        assert (
            "SPDXRef-Package-app1",
            "DocumentRef-vendorlib:SPDXRef-Package-vendorlib",
        ) in links

    @pytest.mark.parametrize("index", [0, 1])
    def test_two_different_files_of_same_format_is_an_error(
        self, manifest, out_dir, pair, index
    ):
        other = pair[index].with_name("other-revision")
        other.write_bytes(pair[index].read_bytes() + b"\n")
        self.declare(manifest, pair[index], other)
        with pytest.raises(ValueError, match="same format.*other-revision"):
            generate_sboms(manifest, out_dir)

    def test_verify_checks_both_received_files(self, manifest, out_dir, pair):
        self.declare(manifest, *pair)
        generate_sboms(manifest, out_dir)
        verifier = TestVerifyCoversBothFormats().verifier
        assert verifier(manifest, out_dir).run() == 0
        for path in pair:
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            assert verifier(manifest, out_dir).run() == 1
            path.write_bytes(original)

    @pytest.mark.parametrize("ext", [".spdx.json", ".spdx"])
    def test_documents_are_valid_spdx(self, manifest, out_dir, pair, ext):
        from spdx_tools.spdx.parser.parse_anything import parse_file
        from spdx_tools.spdx.validation.document_validator import (
            validate_full_spdx_document,
        )

        self.declare(manifest, *pair)
        generate_sboms(manifest, out_dir)
        for path in [*pair, out_dir / f"app1-1.0.0{ext}"]:
            assert validate_full_spdx_document(parse_file(str(path))) == []


class TestSpdxValidity:
    def test_all_generated_documents_are_valid_spdx_2_3(self, generated):
        # SPDX 公式ツール (spdx-tools) によるパース + バリデーション
        from spdx_tools.spdx.parser.parse_anything import parse_file
        from spdx_tools.spdx.validation.document_validator import (
            validate_full_spdx_document,
        )

        doc_files = sorted(generated.glob("*.spdx.json")) + sorted(
            generated.glob("*.spdx")
        )
        assert len(doc_files) == 20
        for doc_file in doc_files:
            document = parse_file(str(doc_file))
            messages = validate_full_spdx_document(document)
            assert messages == [], f"{doc_file.name}: {[str(m) for m in messages]}"
