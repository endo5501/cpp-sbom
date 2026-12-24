"""rehash_sboms: 署名サーバ側での再ハッシュ。

運用 (構成B):
  1. ビルドサーバ: build → generate_sboms で Qt/vendor 等との Relation を
     完全に張った SBOM 群を生成 (この時点のハッシュは未署名バイナリのもの)
  2. 署名サーバ: USB トークンで EXE/DLL に署名 → rehash_sboms で
     生成済み SBOM 群のハッシュだけを署名済みバイナリのものへ更新する

rehash_sboms が入力に必要とするのは「生成済み SBOM ディレクトリ」と
「署名済みバイナリのあるディレクトリ」だけ。Qt SBOM・vendor SBOM・
ビルドマニフェストは不要 (= 署名サーバに配布しなくてよい)。

再ハッシュは相互参照の SHA1 連鎖も維持する: 成果物ハッシュを書き換えると
その SBOM ファイル自体の SHA1 が変わるため、それを ExternalDocumentRef で
参照している他ドキュメントの SHA1 も依存順に更新する。Qt/vendor など
ローカルにないドキュメントへの参照 (署名対象外) は変更しない。
"""

import json
from pathlib import Path

import pytest

from conftest import sha1_of, sha256_of

from sbomgen.generator import generate_sboms
from sbomgen.rehash import rehash_sboms

# test_generator.py の manifest フィクスチャ (fake binaries + qt/vendor) を再利用
from test_generator import (  # noqa: F401
    manifest,
    out_dir,
    tag_value_external_refs,
    tag_value_lines,
)


def load_doc(d: Path, name: str) -> dict:
    return json.loads((d / name).read_text(encoding="utf-8"))


def external_refs_of(doc: dict) -> dict[str, dict]:
    return {r["externalDocumentId"]: r for r in doc.get("externalDocumentRefs", [])}


def package_by_id(doc: dict, spdx_id: str) -> dict:
    return next(p for p in doc["packages"] if p["SPDXID"] == spdx_id)


def checksums_of(pkg: dict) -> dict[str, str]:
    return {c["algorithm"]: c["checksumValue"] for c in pkg["checksums"]}


@pytest.fixture
def artifact_dir(manifest) -> Path:
    # manifest の成果物ファイルは全て同じ bin ディレクトリにある
    first = next(t["file"] for t in manifest["targets"] if "file" in t)
    return Path(first).parent


@pytest.fixture
def generated(manifest, out_dir) -> Path:
    generate_sboms(manifest, out_dir)
    return out_dir


def sign_all_binaries(artifact_dir: Path) -> None:
    """署名を模擬: 各バイナリ末尾にバイト列を追記してハッシュを変える"""
    for f in artifact_dir.iterdir():
        if f.suffix in (".exe", ".dll"):
            with open(f, "ab") as fh:
                fh.write(b"\x00AUTHENTICODE-SIGNATURE-SIMULATION\x00")


class TestArtifactRehash:
    def test_artifact_checksums_updated_to_signed_binary(
        self, generated, artifact_dir
    ):
        before = checksums_of(
            package_by_id(load_doc(generated, "app1-1.0.0.spdx.json"),
                          "SPDXRef-Package-app1")
        )
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        pkg = package_by_id(
            load_doc(generated, "app1-1.0.0.spdx.json"), "SPDXRef-Package-app1"
        )
        after = checksums_of(pkg)
        signed = artifact_dir / "app1.exe"
        assert after["SHA256"] == sha256_of(signed)
        assert after["SHA1"] == sha1_of(signed)
        assert after["SHA256"] != before["SHA256"]

    def test_all_artifact_documents_rehashed(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        for name, pkg_id, filename in [
            ("corelib-1.2.0.spdx.json", "SPDXRef-Package-corelib", "corelib.dll"),
            ("gui1lib-2.0.1.spdx.json", "SPDXRef-Package-gui1lib", "gui1lib.dll"),
            ("service-0.9.0.spdx.json", "SPDXRef-Package-service", "service.exe"),
        ]:
            pkg = package_by_id(load_doc(generated, name), pkg_id)
            assert checksums_of(pkg)["SHA256"] == sha256_of(artifact_dir / filename)


class TestCrossReferenceChain:
    def test_local_external_ref_sha1_follows_rehashed_file(
        self, generated, artifact_dir
    ):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        app1 = load_doc(generated, "app1-1.0.0.spdx.json")
        refs = external_refs_of(app1)
        # app1 → corelib / gui1lib: 参照先 SBOM ファイル (再ハッシュ後) の SHA1 と一致
        assert refs["DocumentRef-corelib"]["checksum"]["checksumValue"] == sha1_of(
            generated / "corelib-1.2.0.spdx.json"
        )
        assert refs["DocumentRef-gui1lib"]["checksum"]["checksumValue"] == sha1_of(
            generated / "gui1lib-2.0.1.spdx.json"
        )

    def test_product_doc_refs_follow_rehashed_repo_docs(
        self, generated, artifact_dir
    ):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        product = load_doc(generated, "product-app1-1.0.0.spdx.json")
        refs = external_refs_of(product)
        assert refs["DocumentRef-app1"]["checksum"]["checksumValue"] == sha1_of(
            generated / "app1-1.0.0.spdx.json"
        )
        assert refs["DocumentRef-corelib"]["checksum"]["checksumValue"] == sha1_of(
            generated / "corelib-1.2.0.spdx.json"
        )
        assert refs["DocumentRef-gui1lib"]["checksum"]["checksumValue"] == sha1_of(
            generated / "gui1lib-2.0.1.spdx.json"
        )


class TestExternalRefsUntouched:
    def test_qt_and_vendor_refs_unchanged(self, generated, artifact_dir):
        # 署名対象外 (ローカルにない) の Qt/vendor 参照 SHA1 は変えない
        app1_before = load_doc(generated, "app1-1.0.0.spdx.json")
        qt_before = external_refs_of(app1_before)["DocumentRef-qtbase"][
            "checksum"
        ]["checksumValue"]
        vendor_before = external_refs_of(app1_before)["DocumentRef-vendorlib"][
            "checksum"
        ]["checksumValue"]

        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        app1_after = load_doc(generated, "app1-1.0.0.spdx.json")
        refs = external_refs_of(app1_after)
        assert refs["DocumentRef-qtbase"]["checksum"]["checksumValue"] == qt_before
        assert (
            refs["DocumentRef-vendorlib"]["checksum"]["checksumValue"] == vendor_before
        )


class TestNoBuildInputsNeeded:
    def test_rehash_works_from_copied_sbom_dir_only(
        self, generated, artifact_dir, tmp_path
    ):
        # 署名サーバを模擬: SBOM 群と署名済みバイナリだけを別ディレクトリへコピー。
        # qt_sbom_dir / vendor SBOM / manifest は一切無い状態で rehash が完結する。
        import shutil

        sign_all_binaries(artifact_dir)
        sign_dir = tmp_path / "signserver-sbom"
        sign_dir.mkdir()
        for f in generated.glob("*.spdx.json"):
            shutil.copy(f, sign_dir)
        sign_bin = tmp_path / "signserver-bin"
        sign_bin.mkdir()
        for f in artifact_dir.iterdir():
            if f.suffix in (".exe", ".dll"):
                shutil.copy(f, sign_bin)

        rehash_sboms(sign_dir, sign_bin)

        pkg = package_by_id(
            load_doc(sign_dir, "app1-1.0.0.spdx.json"), "SPDXRef-Package-app1"
        )
        assert checksums_of(pkg)["SHA256"] == sha256_of(sign_bin / "app1.exe")
        # 相互参照も整合
        refs = external_refs_of(load_doc(sign_dir, "product-app1-1.0.0.spdx.json"))
        assert refs["DocumentRef-app1"]["checksum"]["checksumValue"] == sha1_of(
            sign_dir / "app1-1.0.0.spdx.json"
        )


class TestTagValueRehash:
    def test_tag_value_artifact_checksum_updated(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        lines = tag_value_lines(generated / "app1-1.0.0.spdx")
        signed = artifact_dir / "app1.exe"
        assert f"PackageChecksum: SHA256: {sha256_of(signed)}" in lines
        assert f"PackageChecksum: SHA1: {sha1_of(signed)}" in lines

    def test_tag_value_ref_chain_follows_tag_value_files(
        self, generated, artifact_dir
    ):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        refs = tag_value_external_refs(generated / "app1-1.0.0.spdx")
        assert refs["DocumentRef-corelib"][1] == sha1_of(
            generated / "corelib-1.2.0.spdx"
        )
        product_refs = tag_value_external_refs(generated / "product-app1-1.0.0.spdx")
        assert product_refs["DocumentRef-app1"][1] == sha1_of(
            generated / "app1-1.0.0.spdx"
        )

    def test_json_chain_still_points_at_json_files(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        refs = external_refs_of(load_doc(generated, "app1-1.0.0.spdx.json"))
        assert refs["DocumentRef-corelib"]["checksum"]["checksumValue"] == sha1_of(
            generated / "corelib-1.2.0.spdx.json"
        )

    def test_tag_value_qt_and_vendor_refs_unchanged(self, generated, artifact_dir):
        # Qt の SHA1 は形式ごとに違う (.spdx / .spdx.json)。rehash は Qt SBOM を
        # 入力に取らないので、再計算できない参照は既存タグバリューから保持する。
        before = tag_value_external_refs(generated / "app1-1.0.0.spdx")
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        after = tag_value_external_refs(generated / "app1-1.0.0.spdx")
        assert after["DocumentRef-qtbase"] == before["DocumentRef-qtbase"]
        assert after["DocumentRef-vendorlib"] == before["DocumentRef-vendorlib"]

    def test_received_pair_keeps_sha1_of_each_format(
        self, manifest, out_dir, artifact_dir,  # noqa: F811
        vendor_sbom_file, vendor_sbom_tagvalue_file,
    ):
        manifest["externals"]["Vendorlib::vendorlib"] = {
            "spdx_document": [str(vendor_sbom_file), str(vendor_sbom_tagvalue_file)]
        }
        generate_sboms(manifest, out_dir)
        sign_all_binaries(artifact_dir)
        rehash_sboms(out_dir, artifact_dir)
        ref = external_refs_of(load_doc(out_dir, "app1-1.0.0.spdx.json"))[
            "DocumentRef-vendorlib"
        ]
        assert ref["checksum"]["checksumValue"] == sha1_of(vendor_sbom_file)
        _, sha1 = tag_value_external_refs(out_dir / "app1-1.0.0.spdx")[
            "DocumentRef-vendorlib"
        ]
        assert sha1 == sha1_of(vendor_sbom_tagvalue_file)

    def test_tag_value_regenerated_when_absent(self, generated, artifact_dir):
        # JSON だけを受け取った場合でもタグバリューを生成する (この場合のみ
        # 非ローカル参照は JSON 版の SHA1 を引き継ぐ)
        json_refs = external_refs_of(load_doc(generated, "app1-1.0.0.spdx.json"))
        for f in generated.glob("*.spdx"):
            f.unlink()

        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        refs = tag_value_external_refs(generated / "app1-1.0.0.spdx")
        assert refs["DocumentRef-corelib"][1] == sha1_of(
            generated / "corelib-1.2.0.spdx"
        )
        assert (
            refs["DocumentRef-qtbase"][1]
            == json_refs["DocumentRef-qtbase"]["checksum"]["checksumValue"]
        )

    def test_rehash_from_sbom_dir_only_covers_tag_value(
        self, generated, artifact_dir, tmp_path
    ):
        # 署名サーバには SBOM 群 (両形式) と署名済みバイナリだけを渡す
        import shutil

        sign_all_binaries(artifact_dir)
        sign_dir = tmp_path / "signserver-sbom"
        sign_dir.mkdir()
        for pattern in ("*.spdx.json", "*.spdx"):
            for f in generated.glob(pattern):
                shutil.copy(f, sign_dir)
        sign_bin = tmp_path / "signserver-bin"
        sign_bin.mkdir()
        for f in artifact_dir.iterdir():
            if f.suffix in (".exe", ".dll"):
                shutil.copy(f, sign_bin)

        rehash_sboms(sign_dir, sign_bin)

        lines = tag_value_lines(sign_dir / "app1-1.0.0.spdx")
        assert f"PackageChecksum: SHA256: {sha256_of(sign_bin / 'app1.exe')}" in lines
        refs = tag_value_external_refs(sign_dir / "product-app1-1.0.0.spdx")
        assert refs["DocumentRef-app1"][1] == sha1_of(sign_dir / "app1-1.0.0.spdx")


class TestSbomVersionAndTimestamp:
    """2026年版SBOM最小要素: SBOM データを変更したら SBOM バージョンを更新し、
    タイムスタンプ (最終更新日時) も新しくする。

    rehash はチェックサムの書き換え = データ変更なので、実際に内容が変わった
    ドキュメントの SBOM-Version (creationInfo.comment 内) の patch を上げ、
    created を更新する。変わらなかったドキュメントはバイト一致のまま (冪等)。
    """

    def test_modified_doc_bumps_patch_version(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        # 成果物ハッシュが変わった repo ドキュメントも、参照 SHA1 が変わった
        # 製品ドキュメントも 1.0.0 → 1.0.1
        for name in ["app1-1.0.0.spdx.json", "product-app1-1.0.0.spdx.json"]:
            comment = load_doc(generated, name)["creationInfo"]["comment"]
            assert "SBOM-Version: 1.0.1" in comment.splitlines(), name

    def test_generation_context_preserved(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        comment = load_doc(generated, "app1-1.0.0.spdx.json")["creationInfo"][
            "comment"
        ]
        assert "SBOM-Generation-Context: build" in comment.splitlines()

    def test_modified_doc_gets_new_timestamp(
        self, generated, artifact_dir, monkeypatch
    ):
        import sbomgen.rehash as rehash_mod

        monkeypatch.setattr(
            rehash_mod, "_now_iso", lambda: "2099-01-01T00:00:00Z"
        )
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        doc = load_doc(generated, "app1-1.0.0.spdx.json")
        assert doc["creationInfo"]["created"] == "2099-01-01T00:00:00Z"

    def test_second_rehash_does_not_bump_again(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        rehash_sboms(generated, artifact_dir)
        comment = load_doc(generated, "app1-1.0.0.spdx.json")["creationInfo"][
            "comment"
        ]
        assert "SBOM-Version: 1.0.1" in comment.splitlines()
        assert "SBOM-Version: 1.0.2" not in comment.splitlines()

    def test_tag_value_creator_comment_updated(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        text = (generated / "app1-1.0.0.spdx").read_text(encoding="utf-8")
        assert "SBOM-Version: 1.0.1" in text

    def test_doc_without_version_line_gets_1_0_1(self, generated, artifact_dir):
        # 旧版の生成器で作られた SBOM (comment なし) を署名サーバが受け取った
        # 場合でも、変更したドキュメントには 1.0.0 からの patch として 1.0.1 を付ける
        for f in generated.glob("*.spdx.json"):
            doc = json.loads(f.read_text(encoding="utf-8"))
            doc["creationInfo"].pop("comment", None)
            f.write_text(
                json.dumps(doc, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        comment = load_doc(generated, "app1-1.0.0.spdx.json")["creationInfo"][
            "comment"
        ]
        assert "SBOM-Version: 1.0.1" in comment.splitlines()


class TestPrimaryPackagePurposePreserved:
    """再ハッシュはチェックサムだけを更新する — PrimaryPackagePurpose は
    署名で変わらないので両形式でそのまま残る"""

    def test_purpose_preserved_in_json(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        app = package_by_id(
            load_doc(generated, "app1-1.0.0.spdx.json"), "SPDXRef-Package-app1"
        )
        assert app["primaryPackagePurpose"] == "APPLICATION"
        core = package_by_id(
            load_doc(generated, "corelib-1.2.0.spdx.json"), "SPDXRef-Package-corelib"
        )
        assert core["primaryPackagePurpose"] == "LIBRARY"

    def test_purpose_preserved_in_tag_value(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)

        lines = tag_value_lines(generated / "app1-1.0.0.spdx")
        assert "PrimaryPackagePurpose: APPLICATION" in lines


class TestIdempotenceAndValidity:
    def test_rehash_is_idempotent(self, generated, artifact_dir):
        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        snapshot = {
            f.name: f.read_bytes()
            for pattern in ("*.spdx.json", "*.spdx")
            for f in generated.glob(pattern)
        }
        rehash_sboms(generated, artifact_dir)
        for pattern in ("*.spdx.json", "*.spdx"):
            for f in generated.glob(pattern):
                assert f.read_bytes() == snapshot[f.name], (
                    f"{f.name} changed on 2nd rehash"
                )

    def test_rehashed_documents_are_valid_spdx_2_3(self, generated, artifact_dir):
        from spdx_tools.spdx.parser.parse_anything import parse_file
        from spdx_tools.spdx.validation.document_validator import (
            validate_full_spdx_document,
        )

        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        doc_files = sorted(generated.glob("*.spdx.json")) + sorted(
            generated.glob("*.spdx")
        )
        assert len(doc_files) == 20
        for doc_file in doc_files:
            document = parse_file(str(doc_file))
            messages = validate_full_spdx_document(document)
            assert messages == [], f"{doc_file.name}: {[str(m) for m in messages]}"

    def test_verify_passes_after_signing_and_rehash(
        self, manifest, generated, artifact_dir
    ):
        # 署名 → 再ハッシュ後、verify_sbom の全整合チェック (成果物 SHA256 /
        # ローカル参照 SHA1 / Qt/vendor 参照 SHA1) が通ること
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from verify_sbom import Verifier

        sign_all_binaries(artifact_dir)
        rehash_sboms(generated, artifact_dir)
        assert Verifier(manifest, generated).run() == 0
