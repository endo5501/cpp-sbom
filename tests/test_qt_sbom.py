"""QtSbomIndex: Qt 同梱のタグバリュー .spdx をパースし、
Qt6::<Module> ターゲット名を (ドキュメント, パッケージ SPDXID) に解決する。"""

import pytest

from conftest import REAL_QT_SBOM_DIR, sha1_of

from sbomgen.qt_sbom import QtSbomIndex


class TestResolve:
    def test_resolve_core(self, qt_sbom_dir):
        index = QtSbomIndex.load(qt_sbom_dir)
        ref = index.resolve("Qt6::Core")
        assert ref is not None
        assert ref.repo == "qtbase"
        assert ref.package_spdx_id == "SPDXRef-Package-qtbase-qt-module-Core-abc123def456"
        assert (
            ref.document_namespace
            == "https://qt.io/spdxdocs/qtbase-fixture-host-windows-amd64-target-windows-msvc-amd64-00000000-0000-0000-0000-000000000001"
        )
        assert ref.document_file.name == "qtbase-6.11.1.spdx"

    def test_resolve_core5compat_lives_in_qt5compat_document(self, qt_sbom_dir):
        # Core5Compat は qtbase ではなく qt5compat リポジトリの SBOM に属する
        index = QtSbomIndex.load(qt_sbom_dir)
        ref = index.resolve("Qt6::Core5Compat")
        assert ref is not None
        assert ref.repo == "qt5compat"
        assert (
            ref.package_spdx_id
            == "SPDXRef-Package-qt5compat-qt-module-Core5Compat-fedcba987654"
        )

    @pytest.mark.parametrize("module", ["Widgets", "Xml", "Network"])
    def test_resolve_qtbase_modules(self, qt_sbom_dir, module):
        index = QtSbomIndex.load(qt_sbom_dir)
        ref = index.resolve(f"Qt6::{module}")
        assert ref is not None
        assert ref.repo == "qtbase"
        assert f"qt-module-{module}-" in ref.package_spdx_id

    def test_resolve_unknown_module_returns_none(self, qt_sbom_dir):
        index = QtSbomIndex.load(qt_sbom_dir)
        assert index.resolve("Qt6::DoesNotExist") is None

    def test_non_qt_target_returns_none(self, qt_sbom_dir):
        index = QtSbomIndex.load(qt_sbom_dir)
        assert index.resolve("corelib") is None
        assert index.resolve("Vendorlib::vendorlib") is None

    def test_attribution_package_is_not_matched_as_module(self, qt_sbom_dir):
        # PackageName "Core_Attribution_pcre2" が "Core" の解決を汚染しないこと
        index = QtSbomIndex.load(qt_sbom_dir)
        ref = index.resolve("Qt6::Core")
        assert "Attribution" not in ref.package_spdx_id

    def test_source_spdx_documents_are_ignored(self, qt_sbom_dir):
        # *.source.spdx (REUSE 由来 / SPDX-2.1) は解決対象外
        index = QtSbomIndex.load(qt_sbom_dir)
        ref = index.resolve("Qt6::Core")
        assert "must-not-match" not in ref.package_spdx_id
        assert ".source." not in ref.document_file.name


class TestDocumentChecksum:
    """Qt は同じドキュメントを .spdx と .spdx.json の両方で同梱している
    (DocumentNamespace / SPDXID は一致)。自分たちの SBOM の形式に合わせて
    参照先ファイルを選べるよう、両形式の SHA1 を解決する。"""

    def test_document_sha1_matches_tag_value_file(self, qt_sbom_dir):
        index = QtSbomIndex.load(qt_sbom_dir)
        ref = index.resolve("Qt6::Core")
        assert ref.document_file.name == "qtbase-6.11.1.spdx"
        assert ref.document_sha1 == sha1_of(qt_sbom_dir / "qtbase-6.11.1.spdx")

    def test_json_document_sha1_matches_json_file(self, qt_sbom_dir):
        index = QtSbomIndex.load(qt_sbom_dir)
        ref = index.resolve("Qt6::Core")
        assert ref.document_file_json.name == "qtbase-6.11.1.spdx.json"
        assert ref.document_sha1_json == sha1_of(
            qt_sbom_dir / "qtbase-6.11.1.spdx.json"
        )
        assert ref.document_sha1_json != ref.document_sha1

    def test_falls_back_to_tag_value_when_json_absent(self, qt_sbom_dir, tmp_path):
        # .spdx.json を同梱しない Qt インストールでも動くこと
        import shutil

        shutil.copy(qt_sbom_dir / "qtbase-6.11.1.spdx", tmp_path)
        ref = QtSbomIndex.load(tmp_path).resolve("Qt6::Core")
        assert ref.document_file_json is None
        assert ref.document_sha1_json == ref.document_sha1

    def test_json_ignored_when_namespace_differs(self, qt_sbom_dir, tmp_path):
        # 別ドキュメントを .spdx.json として掴まないこと (SHA1 と名前空間の
        # 組み合わせが壊れると参照が検証不能になる)
        import shutil

        shutil.copy(qt_sbom_dir / "qtbase-6.11.1.spdx", tmp_path)
        (tmp_path / "qtbase-6.11.1.spdx.json").write_text(
            '{"spdxVersion": "SPDX-2.3", '
            '"documentNamespace": "https://qt.io/spdxdocs/some-other-document", '
            '"packages": []}',
            encoding="utf-8",
        )
        ref = QtSbomIndex.load(tmp_path).resolve("Qt6::Core")
        assert ref.document_file_json is None
        assert ref.document_sha1_json == ref.document_sha1


@pytest.mark.skipif(
    not REAL_QT_SBOM_DIR.is_dir(), reason="real Qt 6.11.1 install not present"
)
class TestRealQtInstall:
    """実機の Qt 6.11.1 インストールに対する統合テスト"""

    @pytest.mark.parametrize(
        "target, expected_repo",
        [
            ("Qt6::Core", "qtbase"),
            ("Qt6::Widgets", "qtbase"),
            ("Qt6::Xml", "qtbase"),
            ("Qt6::Network", "qtbase"),
            ("Qt6::Core5Compat", "qt5compat"),
        ],
    )
    def test_resolve_against_real_install(self, target, expected_repo):
        index = QtSbomIndex.load(REAL_QT_SBOM_DIR)
        ref = index.resolve(target)
        assert ref is not None, f"{target} not resolved in real Qt SBOM"
        assert ref.repo == expected_repo
        assert ref.document_namespace.startswith("https://qt.io/spdxdocs/")
        assert ref.document_sha1 == sha1_of(ref.document_file)

    @pytest.mark.parametrize("target", ["Qt6::Core", "Qt6::Core5Compat"])
    def test_real_install_ships_both_formats(self, target):
        # 実機の Qt 6.11.1 は .spdx と .spdx.json を同梱し、名前空間は一致する
        ref = QtSbomIndex.load(REAL_QT_SBOM_DIR).resolve(target)
        assert ref.document_file_json is not None
        assert ref.document_file_json.name.endswith(".spdx.json")
        assert ref.document_sha1_json == sha1_of(ref.document_file_json)
        assert ref.document_sha1_json != ref.document_sha1
