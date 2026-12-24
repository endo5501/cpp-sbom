"""merge_sboms: 生成済み SBOM 群を製品ごとに 1 ドキュメントへまとめる。

取り込むのは sbom_dir にある自社生成ドキュメントだけ。Qt・受領 SBOM は
ExternalDocumentRef のまま残る。
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import sha1_of, sha256_of

from sbomgen.generator import dumps_spdx, generate_sboms
from sbomgen.merge import merge_sboms
from sbomgen.rehash import rehash_sboms

from test_generator import (  # noqa: F401
    external_refs_of,
    load_doc,
    make_fake_binary,
    manifest,
    out_dir,
    package_by_id,
    relationships_of,
    tag_value_external_refs,
)
from test_rehash import artifact_dir, checksums_of, sign_all_binaries  # noqa: F401

CLI = Path(__file__).parent.parent / "scripts" / "merge_sbom.py"
APP1 = "product-app1-1.0.0-merged"
APP2 = "product-app2-1.0.0-merged"


@pytest.fixture
def merged_dir(tmp_path) -> Path:
    return tmp_path / "sbom-merged"


@pytest.fixture
def merge(manifest, out_dir, merged_dir):  # noqa: F811
    """manifest (テスト側で編集可) から生成 -> マージし、JSON を読む関数を返す"""

    def run(name: str = APP1) -> dict:
        generate_sboms(manifest, out_dir)
        merge_sboms(out_dir, merged_dir)
        return load_doc(merged_dir, f"{name}.spdx.json")

    return run


def target_of(manifest: dict, name: str) -> dict:  # noqa: F811
    return next(t for t in manifest["targets"] if t["name"] == name)


def names_of(doc: dict) -> list[str]:
    return sorted(p["name"] for p in doc["packages"])


def edit_doc(sbom_dir: Path, name: str, edit) -> None:
    path = sbom_dir / name
    doc = json.loads(path.read_text(encoding="utf-8"))
    edit(doc)
    path.write_text(dumps_spdx(doc), encoding="utf-8")


def assert_references_resolve(doc: dict) -> None:
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(ids) == len(set(ids))
    known = {"SPDXRef-DOCUMENT", *ids}
    declared = set(external_refs_of(doc))
    used = set()
    for rel in doc["relationships"]:
        assert rel["spdxElementId"] in known
        related = rel["relatedSpdxElement"]
        if related.startswith("DocumentRef-"):
            used.add(related.split(":")[0])
        else:
            assert related in known
    assert used == declared


class TestOutput:
    def test_one_document_per_product_in_both_formats(self, merge, merged_dir):
        merge()
        stems = ["product-app1", "product-app2", "product-service"]
        assert {p.name for p in merged_dir.iterdir()} == {
            f"{s}-1.0.0-merged{ext}" for s in stems for ext in (".spdx", ".spdx.json")
        }

    def test_product_filter(self, manifest, out_dir, merged_dir):  # noqa: F811
        generate_sboms(manifest, out_dir)
        summary = merge_sboms(out_dir, merged_dir, ["product-app1"])
        expected = {f"{APP1}.spdx", f"{APP1}.spdx.json"}
        assert {p.name for p in merged_dir.iterdir()} == expected
        assert {p.name for p in summary["written"]} == expected

    def test_document_metadata(self, merge, out_dir):  # noqa: F811
        doc = merge()
        source = load_doc(out_dir, "product-app1-1.0.0.spdx.json")
        assert doc["name"] == APP1
        assert doc["documentNamespace"] != source["documentNamespace"]
        assert doc["documentNamespace"].startswith("https://sbom.example.com/spdxdocs/")
        assert doc["creationInfo"]["creators"] == source["creationInfo"]["creators"]
        assert "SBOM-Version: 1.0.0" in doc["creationInfo"]["comment"]
        assert "SBOM-Generation-Context: build" in doc["creationInfo"]["comment"]

    def test_namespace_is_deterministic_and_follows_content(
        self, manifest, out_dir, merged_dir, artifact_dir  # noqa: F811
    ):
        def namespace() -> str:
            merge_sboms(out_dir, merged_dir)
            return load_doc(merged_dir, f"{APP1}.spdx.json")["documentNamespace"]

        generate_sboms(manifest, out_dir)
        first = namespace()
        assert namespace() == first
        sign_all_binaries(artifact_dir)
        rehash_sboms(out_dir, artifact_dir)
        assert namespace() != first

    def test_inputs_are_not_modified(self, manifest, out_dir, merged_dir):  # noqa: F811
        generate_sboms(manifest, out_dir)
        before = {p.name: p.read_bytes() for p in out_dir.iterdir()}
        merge_sboms(out_dir, merged_dir)
        assert {p.name: p.read_bytes() for p in out_dir.iterdir()} == before


class TestContents:
    def test_only_the_products_own_components(self, merge):
        doc = merge()
        assert names_of(doc) == ["SQLite", "app1", "corelib", "gui1lib", "product-app1"]
        assert_references_resolve(doc)

    def test_packages_are_copied_verbatim(self, merge, out_dir):  # noqa: F811
        doc = merge()
        source = load_doc(out_dir, "corelib-1.2.0.spdx.json")
        for spdx_id in ("SPDXRef-Package-corelib", "SPDXRef-Package-SQLite"):
            assert package_by_id(doc, spdx_id) == package_by_id(source, spdx_id)

    def test_relationships_become_internal(self, merge):
        doc = merge()
        assert relationships_of(doc, "DESCRIBES") == [
            ("SPDXRef-DOCUMENT", "SPDXRef-Package-product-app1")
        ]
        assert (
            "SPDXRef-Package-product-app1", "SPDXRef-Package-app1",
        ) in relationships_of(doc, "CONTAINS")
        assert (
            "SPDXRef-Package-product-app1", "SPDXRef-Package-corelib",
        ) in relationships_of(doc, "DEPENDS_ON")
        assert (
            "SPDXRef-Package-app1", "SPDXRef-Package-corelib",
        ) in relationships_of(doc, "DYNAMIC_LINK")
        assert relationships_of(doc, "STATIC_LINK") == [
            ("SPDXRef-Package-corelib", "SPDXRef-Package-SQLite")
        ]

    def test_runtime_load_comment_is_kept(self, merge):
        doc = merge(APP2)
        assert_references_resolve(doc)
        rel = next(
            r for r in doc["relationships"]
            if r["spdxElementId"] == "SPDXRef-Package-app2"
            and r["relatedSpdxElement"] == "SPDXRef-Package-pluginlib"
        )
        assert "LoadLibrary" in rel["comment"]

    def test_license_definitions(self, merge, merged_dir):
        doc = merge()
        assert [i["licenseId"] for i in doc["hasExtractedLicensingInfos"]] == [
            "LicenseRef-MyCompany-Proprietary"
        ]
        service = load_doc(merged_dir, "product-service-1.0.0-merged.spdx.json")
        assert "hasExtractedLicensingInfos" not in service

    def test_unrelated_artifact_of_same_repo_is_excluded(self, manifest, merge):  # noqa: F811
        file = make_fake_binary(Path(target_of(manifest, "corelib")["file"]).parent,
                                "coretool.exe")
        manifest["targets"].append({
            "name": "coretool", "type": "EXECUTABLE", "repo": "corelib",
            "version": "1.2.0", "file": str(file), "links": ["Qt6::Network"],
        })
        doc = merge()
        assert "coretool" not in names_of(doc)
        assert_references_resolve(doc)


class TestExternalReferences:
    def test_qt_and_received_refs_remain(self, merge):
        assert set(external_refs_of(merge())) == {
            "DocumentRef-qtbase", "DocumentRef-vendorlib",
            "DocumentRef-extlib", "DocumentRef-exttool",
        }

    def test_qt_sha1_matches_each_format(self, merge, merged_dir, qt_sbom_dir):
        ref = external_refs_of(merge())["DocumentRef-qtbase"]
        assert ref["checksum"]["checksumValue"] == sha1_of(
            qt_sbom_dir / "qtbase-6.11.1.spdx.json"
        )
        _, sha1 = tag_value_external_refs(merged_dir / f"{APP1}.spdx")["DocumentRef-qtbase"]
        assert sha1 == sha1_of(qt_sbom_dir / "qtbase-6.11.1.spdx")

    def test_received_pair_sha1_matches_each_format(
        self, manifest, merge, merged_dir,  # noqa: F811
        vendor_sbom_file, vendor_sbom_tagvalue_file,
    ):
        manifest["externals"]["Vendorlib::vendorlib"] = {
            "spdx_document": [str(vendor_sbom_file), str(vendor_sbom_tagvalue_file)]
        }
        ref = external_refs_of(merge())["DocumentRef-vendorlib"]
        assert ref["checksum"]["checksumValue"] == sha1_of(vendor_sbom_file)
        _, sha1 = tag_value_external_refs(merged_dir / f"{APP1}.spdx")[
            "DocumentRef-vendorlib"
        ]
        assert sha1 == sha1_of(vendor_sbom_tagvalue_file)

    def test_same_ref_id_for_different_documents(
        self, manifest, out_dir, merged_dir, artifact_dir  # noqa: F811
    ):
        generate_sboms(manifest, out_dir)
        other = "https://vendor.example.org/other"

        def edit(doc):
            external_refs_of(doc)["DocumentRef-vendorlib"]["spdxDocument"] = other

        edit_doc(out_dir, "app1-1.0.0.spdx.json", edit)
        rehash_sboms(out_dir, artifact_dir)  # SHA1 連鎖を張り直す
        merge_sboms(out_dir, merged_dir)
        doc = load_doc(merged_dir, f"{APP1}.spdx.json")
        assert_references_resolve(doc)
        refs = {r["spdxDocument"]: r["externalDocumentId"]
                for r in doc["externalDocumentRefs"]}
        assert len(refs) == 5
        targets = [b for a, b in relationships_of(doc, "DYNAMIC_LINK")
                   if a == "SPDXRef-Package-app1"]
        assert f"{refs[other]}:SPDXRef-Package-vendorlib" in targets

    def test_conflicting_external_sha1_is_an_error(
        self, manifest, out_dir, merged_dir, artifact_dir  # noqa: F811
    ):
        generate_sboms(manifest, out_dir)

        def edit(doc):
            ref = external_refs_of(doc)["DocumentRef-vendorlib"]
            ref["checksum"]["checksumValue"] = "0" * 40

        edit_doc(out_dir, "app1-1.0.0.spdx.json", edit)
        rehash_sboms(out_dir, artifact_dir)
        with pytest.raises(ValueError, match="vendorlib"):
            merge_sboms(out_dir, merged_dir)


class TestCollisions:
    def test_identical_embedded_package_is_shared(self, manifest, merge):  # noqa: F811
        target_of(manifest, "app1")["links"].append("sqlite")
        doc = merge()
        assert names_of(doc).count("SQLite") == 1
        assert sorted(relationships_of(doc, "STATIC_LINK")) == [
            ("SPDXRef-Package-app1", "SPDXRef-Package-SQLite"),
            ("SPDXRef-Package-corelib", "SPDXRef-Package-SQLite"),
        ]

    def test_different_package_with_same_id_is_renamed(
        self, manifest, out_dir, merged_dir, artifact_dir  # noqa: F811
    ):
        target_of(manifest, "app1")["links"].append("sqlite")
        generate_sboms(manifest, out_dir)

        def edit(doc):
            package_by_id(doc, "SPDXRef-Package-SQLite")["versionInfo"] = "3.0.0"

        edit_doc(out_dir, "app1-1.0.0.spdx.json", edit)
        rehash_sboms(out_dir, artifact_dir)
        merge_sboms(out_dir, merged_dir)
        doc = load_doc(merged_dir, f"{APP1}.spdx.json")
        assert_references_resolve(doc)
        versions = {
            source: package_by_id(doc, related)["versionInfo"]
            for source, related in relationships_of(doc, "STATIC_LINK")
        }
        assert versions == {
            "SPDXRef-Package-app1": "3.0.0", "SPDXRef-Package-corelib": "3.53.3",
        }

    def test_renamed_package_is_shared_when_identical(
        self, manifest, out_dir, merged_dir, artifact_dir  # noqa: F811
    ):
        for name in ("app1", "gui1lib"):
            target_of(manifest, name)["links"].append("sqlite")
        generate_sboms(manifest, out_dir)

        def edit(doc):
            package_by_id(doc, "SPDXRef-Package-SQLite")["versionInfo"] = "3.0.0"

        # 先に取り込まれる app1 側と異なる版が 2 回現れる
        for name in ("corelib-1.2.0.spdx.json", "gui1lib-2.0.1.spdx.json"):
            edit_doc(out_dir, name, edit)
        rehash_sboms(out_dir, artifact_dir)
        merge_sboms(out_dir, merged_dir)
        doc = load_doc(merged_dir, f"{APP1}.spdx.json")
        assert_references_resolve(doc)
        assert names_of(doc).count("SQLite") == 2

    def test_product_named_like_its_artifact(self, manifest, merge):  # noqa: F811
        manifest["products"] = [
            {"name": "app1", "version": "9.0.0", "root_targets": ["app1"]}
        ]
        doc = merge("app1-9.0.0-merged")
        assert_references_resolve(doc)
        assert names_of(doc).count("app1") == 2
        [(product, artifact)] = relationships_of(doc, "CONTAINS")
        assert package_by_id(doc, product)["versionInfo"] == "9.0.0"
        assert package_by_id(doc, artifact)["packageFileName"] == "app1.exe"

    def test_conflicting_license_text_is_an_error(
        self, manifest, out_dir, merged_dir, artifact_dir  # noqa: F811
    ):
        lic = "LicenseRef-MyCompany-Proprietary"
        target_of(manifest, "app1")["license_declared"] = lic
        generate_sboms(manifest, out_dir)

        def edit(doc):
            doc["hasExtractedLicensingInfos"][0]["extractedText"] = "other"

        edit_doc(out_dir, "app1-1.0.0.spdx.json", edit)
        rehash_sboms(out_dir, artifact_dir)
        with pytest.raises(ValueError, match=lic):
            merge_sboms(out_dir, merged_dir)


class TestErrors:
    def test_unknown_product(self, manifest, out_dir, merged_dir):  # noqa: F811
        generate_sboms(manifest, out_dir)
        with pytest.raises(ValueError, match="no-such-product"):
            merge_sboms(out_dir, merged_dir, ["product-app1", "no-such-product"])

    def test_no_products(self, manifest, out_dir, merged_dir):  # noqa: F811
        manifest["products"] = []
        generate_sboms(manifest, out_dir)
        with pytest.raises(ValueError, match="product"):
            merge_sboms(out_dir, merged_dir)

    def test_output_must_differ_from_input(self, manifest, out_dir):  # noqa: F811
        generate_sboms(manifest, out_dir)
        with pytest.raises(ValueError, match="out"):
            merge_sboms(out_dir, out_dir / ".." / out_dir.name)

    @pytest.mark.parametrize("name", ["corelib-1.2.0.spdx.json", "corelib-1.2.0.spdx"])
    def test_stale_document_writes_nothing(
        self, manifest, out_dir, merged_dir, name  # noqa: F811
    ):
        generate_sboms(manifest, out_dir)
        with open(out_dir / name, "ab") as fh:
            fh.write(b"\n")
        with pytest.raises(ValueError, match=re.escape(name)):
            merge_sboms(out_dir, merged_dir)
        assert not merged_dir.exists()


class TestAfterSigning:
    def test_signed_hashes_are_carried_over(
        self, manifest, out_dir, merged_dir, artifact_dir  # noqa: F811
    ):
        generate_sboms(manifest, out_dir)
        sign_all_binaries(artifact_dir)
        rehash_sboms(out_dir, artifact_dir)
        merge_sboms(out_dir, merged_dir)
        doc = load_doc(merged_dir, f"{APP1}.spdx.json")
        pkg = package_by_id(doc, "SPDXRef-Package-app1")
        assert checksums_of(pkg)["SHA256"] == sha256_of(artifact_dir / "app1.exe")


@pytest.mark.parametrize("ext", [".spdx.json", ".spdx"])
def test_merged_document_is_valid_spdx(merge, merged_dir, ext):
    from spdx_tools.spdx.parser.parse_anything import parse_file
    from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document

    merge()
    for path in merged_dir.glob(f"*{ext}"):
        assert validate_full_spdx_document(parse_file(str(path))) == []


class TestCli:
    def run(self, *args):
        return subprocess.run(
            [sys.executable, str(CLI), *map(str, args)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )

    def test_merges_and_reports_remaining_refs(self, manifest, out_dir, merged_dir):  # noqa: F811
        generate_sboms(manifest, out_dir)
        result = self.run("--sbom-dir", out_dir, "--out-dir", merged_dir,
                          "--product", "product-app1", "--product", "product-app2")
        assert result.returncode == 0, result.stderr
        assert len(list(merged_dir.iterdir())) == 4
        assert "vendorlib" in result.stdout

    def test_error_exit_code(self, manifest, out_dir, merged_dir):  # noqa: F811
        generate_sboms(manifest, out_dir)
        result = self.run("--sbom-dir", out_dir, "--out-dir", merged_dir,
                          "--product", "nope")
        assert result.returncode == 1
        assert "nope" in result.stderr
        assert "Traceback" not in result.stderr
