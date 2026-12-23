"""生成済み SBOM 群を製品ごとに 1 ドキュメントへまとめる (標準ライブラリのみ)。

入力は「生成済み SBOM ディレクトリ」だけ。そこにあるドキュメント (自社生成分)
を製品 SBOM に取り込み、ドキュメント間参照を文書内参照へ置き換える。Qt・受領
SBOM はディレクトリに無いので ExternalDocumentRef のまま残る。

製品パッケージから Relationship をパッケージ単位で辿るため、1 リポジトリに
複数の成果物があっても製品と無関係なものは含まれない。

コード署名する場合は rehash の後に実行する (マージ結果は rehash の対象外)。
"""

from __future__ import annotations

import re
import uuid
from collections import deque
from pathlib import Path

from .generator import _DocBuilder, _sha1
from .rehash import _load_docs, _tagvalue_ref_sha1

_JSON_SUFFIX = ".spdx.json"
_LICENSE_REF = re.compile(r"LicenseRef-[A-Za-z0-9.\-]+")


class _SourceDoc:
    """マージ元ドキュメント 1 つ分の索引"""

    def __init__(self, path: Path, doc: dict):
        self.path = path
        self.doc = doc
        self.stem = path.name[: -len(_JSON_SUFFIX)]
        self.tagvalue_path = path.with_name(self.stem + ".spdx")
        self.namespace: str = doc["documentNamespace"]
        self.sha1 = _sha1(path)
        self.packages = {p["SPDXID"]: p for p in doc.get("packages", [])}
        self.refs = {
            r["externalDocumentId"]: r for r in doc.get("externalDocumentRefs", [])
        }
        # タグバリュー版は Qt 等の参照 SHA1 が JSON 版と異なる
        self.tagvalue_ref_sha1 = _tagvalue_ref_sha1(self.tagvalue_path)
        self.licenses = {
            i["licenseId"]: i for i in doc.get("hasExtractedLicensingInfos", [])
        }

    def product_package(self) -> dict | None:
        """製品ドキュメントなら製品パッケージを返す。

        成果物パッケージには必ず packageFileName が付くので、それを持たない
        パッケージを DESCRIBES しているのが製品ドキュメント。
        """
        for rel in self.doc.get("relationships", []):
            if rel["relationshipType"] == "DESCRIBES":
                pkg = self.packages.get(rel["relatedSpdxElement"])
                if pkg and "packageFileName" not in pkg:
                    return pkg
        return None


def _unique_id(base: str, used) -> str:
    candidate, n = base, 2
    while candidate in used:
        candidate = f"{base}-{n}"
        n += 1
    return candidate


class _ProductMerger:
    def __init__(self, root: _SourceDoc, sources: dict[str, _SourceDoc]):
        self.root = root
        self.sources = sources
        self.builder = _DocBuilder(
            f"{root.doc['name']}-merged", "", root.doc["creationInfo"]["creators"]
        )
        self.merged_docs: dict[str, _SourceDoc] = {}
        self.packages: dict[str, dict] = {}  # マージ後の SPDXID -> パッケージ
        self.new_ids: dict[tuple[str, str], str] = {}  # (名前空間, 元の SPDXID) -> 新 ID
        self.external_ids: dict[str, str] = {}  # 外部ドキュメントの名前空間 -> DocumentRef
        self.tagvalue_sha1_by_ns: dict[str, str] = {}
        self.queue: deque[tuple[_SourceDoc, str]] = deque()

    def _enter_document(self, source: _SourceDoc) -> None:
        """取り込む前に、記録された SHA1 と参照先の実ファイルを照合する。

        マージすると SHA1 連鎖が消えるため、新旧の混在を検出できる最後の機会。
        """
        if source.namespace in self.merged_docs:
            return
        self.merged_docs[source.namespace] = source
        for ref in source.refs.values():
            target = self.sources.get(ref["spdxDocument"])
            if target is None:
                continue
            if ref["checksum"]["checksumValue"] != target.sha1:
                raise ValueError(
                    f"{source.path.name}: recorded SHA1 of {target.path.name} "
                    "does not match the file (regenerate or rehash the SBOMs)"
                )
            recorded = source.tagvalue_ref_sha1.get(target.namespace)
            if (
                recorded is not None
                and target.tagvalue_path.is_file()
                and recorded != _sha1(target.tagvalue_path)
            ):
                raise ValueError(
                    f"{source.tagvalue_path.name}: recorded SHA1 of "
                    f"{target.tagvalue_path.name} does not match the file "
                    "(regenerate or rehash the SBOMs)"
                )

    def _add_package(self, source: _SourceDoc, spdx_id: str) -> str:
        """パッケージを取り込み、マージ後の SPDXID を返す"""
        key = (source.namespace, spdx_id)
        if key in self.new_ids:
            return self.new_ids[key]
        pkg = source.packages.get(spdx_id)
        if pkg is None:
            raise ValueError(f"{spdx_id} not found in {source.path.name}")
        self._enter_document(source)

        # 同じ ID でも内容が同一なら共有し (複数の成果物に埋め込まれた OSS 等)、
        # 異なるなら別物なので改名する
        others = {i for i, existing in self.packages.items() if existing != pkg}
        new_id = _unique_id(spdx_id, others)
        if new_id not in self.packages:
            self.packages[new_id] = pkg
            self.builder.add_package({**pkg, "SPDXID": new_id})
            self._add_licenses(source, pkg)
        self.new_ids[key] = new_id
        self.queue.append((source, spdx_id))
        return new_id

    def _add_licenses(self, source: _SourceDoc, pkg: dict) -> None:
        for field in ("licenseConcluded", "licenseDeclared"):
            for license_id in _LICENSE_REF.findall(pkg.get(field, "")):
                definition = source.licenses.get(license_id)
                if definition is None:
                    continue
                self.builder.add_extracted_license(definition)
                if self.builder.extracted_licenses[license_id] != definition:
                    raise ValueError(
                        f"conflicting definitions of {license_id} "
                        f"(found in {source.path.name})"
                    )

    def _add_external_ref(self, source: _SourceDoc, ref: dict) -> str:
        """取り込まないドキュメントへの参照を名前空間ごとに 1 つへまとめる"""
        namespace = ref["spdxDocument"]
        sha1 = ref["checksum"]["checksumValue"]
        tagvalue_sha1 = source.tagvalue_ref_sha1.get(namespace, sha1)
        ref_id = self.external_ids.get(namespace)
        if ref_id is None:
            ref_id = _unique_id(ref["externalDocumentId"], self.builder.external_refs)
            self.external_ids[namespace] = ref_id
            self.builder.add_external_ref(ref_id, namespace, sha1)
            self.tagvalue_sha1_by_ns[namespace] = tagvalue_sha1
        elif (
            self.builder.external_refs[ref_id]["checksum"]["checksumValue"] != sha1
            or self.tagvalue_sha1_by_ns[namespace] != tagvalue_sha1
        ):
            raise ValueError(
                f"conflicting SHA1 for external document {namespace} "
                f"(found in {source.path.name})"
            )
        return ref_id

    def _resolve(self, source: _SourceDoc, element: str) -> str:
        """source 内での要素参照を、マージ後ドキュメントでの参照に変換する"""
        ref_id, sep, spdx_id = element.partition(":")
        if not sep:
            return self._add_package(source, element)
        ref = source.refs.get(ref_id)
        if ref is None:
            raise ValueError(f"{source.path.name}: undeclared {ref_id}")
        target = self.sources.get(ref["spdxDocument"])
        if target is not None:
            return self._add_package(target, spdx_id)
        return f"{self._add_external_ref(source, ref)}:{spdx_id}"

    def build(self) -> None:
        root_id = self._add_package(self.root, self.root.product_package()["SPDXID"])
        self.builder.add_relationship("SPDXRef-DOCUMENT", "DESCRIBES", root_id)
        while self.queue:
            source, spdx_id = self.queue.popleft()
            for rel in source.doc.get("relationships", []):
                if rel["spdxElementId"] == spdx_id:
                    self.builder.add_relationship(
                        self.new_ids[source.namespace, spdx_id],
                        rel["relationshipType"],
                        self._resolve(source, rel["relatedSpdxElement"]),
                        comment=rel.get("comment"),
                    )

        # 取り込んだ内容から決まる名前空間 (同じ入力なら同じ値)
        base = self.root.namespace.rsplit("/", 1)[0]
        seed = "\n".join(
            [self.root.namespace, *sorted(d.sha1 for d in self.merged_docs.values())]
        )
        self.builder.namespace = (
            f"{base}/{self.builder.name}-{uuid.uuid5(uuid.NAMESPACE_URL, seed)}"
        )


def merge_sboms(
    sbom_dir: str | Path,
    out_dir: str | Path,
    products: list[str] | None = None,
) -> dict:
    """製品ごとにマージした SBOM を out_dir へ両形式で書き出す。

    products は製品パッケージ名での絞り込み (省略時は全製品)。
    戻り値は summary (書き出しパスと、製品ドキュメント名ごとに残った外部参照の
    名前空間)。1 つでもマージできない製品があれば何も書き出さない。
    """
    sbom_dir, out_dir = Path(sbom_dir), Path(out_dir)
    if sbom_dir.resolve() == out_dir.resolve():
        raise ValueError(
            "out_dir must differ from sbom_dir (merged documents would be picked "
            "up as inputs by later merge/rehash/verify runs)"
        )

    sources: dict[str, _SourceDoc] = {}
    for path, doc in _load_docs(sbom_dir):
        source = _SourceDoc(path, doc)
        other = sources.setdefault(source.namespace, source)
        if other is not source:
            raise ValueError(
                f"{other.path.name} and {path.name} have the same documentNamespace"
            )

    roots = [(pkg["name"], s) for s in sources.values() if (pkg := s.product_package())]
    if not roots:
        raise ValueError(f"no product SBOM found in {sbom_dir}")
    if products:
        unknown = sorted(set(products) - {name for name, _ in roots})
        if unknown:
            raise ValueError(
                f"unknown product: {', '.join(unknown)} "
                f"(available: {', '.join(sorted({name for name, _ in roots}))})"
            )
        roots = [(name, s) for name, s in roots if name in products]

    mergers = [_ProductMerger(source, sources) for _, source in roots]
    for merger in mergers:
        merger.build()

    out_dir.mkdir(parents=True, exist_ok=True)
    summary: dict = {"written": [], "external_documents": {}}
    for merger in mergers:
        doc_name = f"{merger.root.stem}-merged"
        summary["written"].extend(
            merger.builder.write(out_dir, doc_name, merger.tagvalue_sha1_by_ns)
        )
        summary["external_documents"][doc_name] = sorted(merger.external_ids)
    return summary
