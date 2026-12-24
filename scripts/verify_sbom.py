#!/usr/bin/env python3
"""生成された SBOM の相互参照整合性を機械的に検証する (標準ライブラリのみ)。

検証内容:
  1. 各 ExternalDocumentRef について、参照先ドキュメントファイルを
     DocumentNamespace で特定し、記載 SHA1 が実ファイルと一致すること
  2. "DocumentRef-x:SPDXRef-y" 形式で参照している SPDXID が、
     参照先ドキュメント内に実在すること
  3. 成果物 Package の記載チェックサム (SHA256) が実バイナリと一致すること

生成した SBOM は JSON (.spdx.json) とタグバリュー (.spdx) の両形式を検証する。
受領 SBOM (externals) は両形式を受領していれば同じ形式のものと、片方だけなら
そのファイルと照合する。SHA1 連鎖は
形式ごとに自己完結しているため (JSON は参照先の .spdx.json、タグバリューは
参照先の .spdx を指す)、参照先ドキュメントの解決も同形式内で行う。

usage: python verify_sbom.py --manifest <build/sbom_manifest.json> --sbom-dir <build/sbom>
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


def sha1_of(path: Path) -> str:
    return hashlib.sha1(path.read_bytes()).hexdigest()


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Doc:
    """検証に必要な情報だけを取り出したドキュメント表現 (JSON / タグバリュー共通)

    external_refs: [(DocumentRef-x, DocumentNamespace, SHA1), ...]
    related:       Relationship の relatedSpdxElement 値
    packages:      [(PackageName, {algorithm: checksum}), ...]
    """

    def __init__(
        self,
        path: Path,
        namespace: str,
        spdx_ids: set[str],
        external_refs: list[tuple[str, str, str]],
        related: list[str],
        packages: list[tuple[str, dict[str, str]]],
    ):
        self.path = path
        self.namespace = namespace
        self.spdx_ids = spdx_ids
        self.external_refs = external_refs
        self.related = related
        self.packages = packages


def load_json_doc(path: Path) -> Doc:
    doc = json.loads(path.read_text(encoding="utf-8"))
    spdx_ids = {doc.get("SPDXID", "")}
    packages = []
    for pkg in doc.get("packages", []):
        spdx_ids.add(pkg["SPDXID"])
        packages.append(
            (
                pkg["name"],
                {c["algorithm"]: c["checksumValue"] for c in pkg.get("checksums", [])},
            )
        )
    for f in doc.get("files", []):
        spdx_ids.add(f["SPDXID"])
    return Doc(
        path=path,
        namespace=doc["documentNamespace"],
        spdx_ids=spdx_ids,
        external_refs=[
            (
                ref["externalDocumentId"],
                ref["spdxDocument"],
                ref["checksum"]["checksumValue"],
            )
            for ref in doc.get("externalDocumentRefs", [])
        ],
        related=[r["relatedSpdxElement"] for r in doc.get("relationships", [])],
        packages=packages,
    )


def _tag_value_lines(path: Path):
    """タグ行を (tag, value) で返す (<text> ブロックの中身は読み飛ばす)"""
    in_text = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if in_text:
            in_text = "</text>" not in line
            continue
        tag, sep, value = line.partition(":")
        if not sep or tag.startswith("#"):
            continue
        value = value.strip()
        if value.startswith("<text>") and "</text>" not in value:
            in_text = True
        yield tag.strip(), value


def load_tag_value_doc(path: Path) -> Doc:
    namespace = ""
    spdx_ids: set[str] = set()
    external_refs: list[tuple[str, str, str]] = []
    related: list[str] = []
    packages: list[tuple[str, dict[str, str]]] = []
    for tag, value in _tag_value_lines(path):
        if tag == "DocumentNamespace":
            namespace = value
        elif tag == "SPDXID":
            spdx_ids.add(value)
        elif tag == "ExternalDocumentRef":
            # "DocumentRef-x <namespace> SHA1: <hash>"
            ref_id, ref_ns, _algorithm, sha1 = value.split()
            external_refs.append((ref_id, ref_ns, sha1))
        elif tag == "Relationship":
            related.append(value.split(" ", 2)[2])
        elif tag == "PackageName":
            packages.append((value, {}))
        elif tag == "PackageChecksum" and packages:
            algorithm, _, checksum = value.partition(":")
            packages[-1][1][algorithm.strip()] = checksum.strip()
    return Doc(path, namespace, spdx_ids, external_refs, related, packages)


def load_doc(path: Path) -> tuple[Doc, bool]:
    """JSON / タグバリューのどちらの形式でも (Doc, JSON か) で読む (受領 SBOM 用)。

    形式は拡張子ではなく中身で判別する — 受領 SBOM のファイル名は
    相手の都合で決まるため。
    """
    text = path.read_text(encoding="utf-8", errors="replace").lstrip("﻿")
    if text.lstrip().startswith("{"):
        return load_json_doc(path), True
    return load_tag_value_doc(path), False


def namespace_of_tag_value(path: Path) -> str:
    for tag, value in _tag_value_lines(path):
        if tag == "DocumentNamespace":
            return value
    return ""


class Verifier:
    """JSON / タグバリューそれぞれの SHA1 連鎖を、同形式内で解決して検証する"""

    def __init__(self, manifest: dict, sbom_dir: Path):
        self.errors: list[str] = []
        self.checked = 0

        # 1) 自分たちが生成したドキュメント (両形式)
        self.generated_json = [load_json_doc(p) for p in sorted(sbom_dir.glob("*.spdx.json"))]
        self.generated_tag_value = [
            load_tag_value_doc(p) for p in sorted(sbom_dir.glob("*.spdx"))
        ]

        # 2) Qt 同梱ドキュメント — 両形式が同梱されるので形式ごとに引き当てる
        qt_json: dict[str, Doc] = {}
        qt_tag_value: dict[str, Doc] = {}
        qt_dir = manifest.get("qt_sbom_dir")
        if qt_dir and Path(qt_dir).is_dir():
            for path in Path(qt_dir).glob("*.spdx"):
                if path.name.endswith(".source.spdx"):
                    continue
                doc = load_tag_value_doc(path)
                if not doc.namespace:
                    continue
                qt_tag_value[doc.namespace] = doc
                json_path = path.with_name(path.name + ".json")
                json_doc = load_json_doc(json_path) if json_path.is_file() else None
                if json_doc is not None and json_doc.namespace == doc.namespace:
                    qt_json[doc.namespace] = json_doc
                else:
                    # JSON 版が無い/別ドキュメント — 生成器もタグバリューを参照する
                    qt_json[doc.namespace] = doc

        # 3) 受領ドキュメント — 片方の形式しか無ければ両方の索引で同じものを使う
        received_json: dict[str, Doc] = {}
        received_tag_value: dict[str, Doc] = {}
        for info in manifest.get("externals", {}).values():
            paths = info["spdx_document"]
            for path in [paths] if isinstance(paths, str) else paths:
                doc, is_json = load_doc(Path(path))
                (received_json if is_json else received_tag_value)[doc.namespace] = doc

        self.index_json = {
            **qt_json,
            **received_tag_value,
            **received_json,
            **{d.namespace: d for d in self.generated_json},
        }
        self.index_tag_value = {
            **qt_tag_value,
            **received_json,
            **received_tag_value,
            **{d.namespace: d for d in self.generated_tag_value},
        }

        # 成果物ファイル (チェックサム照合用)
        self.artifact_files = {
            t["name"]: Path(t["file"])
            for t in manifest.get("targets", [])
            if "file" in t
        }

    def error(self, message: str) -> None:
        self.errors.append(message)

    def verify_document(self, doc: Doc, index: dict[str, Doc]) -> None:
        name = doc.path.name

        # ExternalDocumentRef: namespace 解決 + SHA1 照合
        ref_map: dict[str, Doc] = {}
        for ref_id, ns, recorded in doc.external_refs:
            target = index.get(ns)
            if target is None:
                self.error(f"{name}: {ref_id} -> unknown namespace {ns}")
                continue
            actual = sha1_of(target.path)
            self.checked += 1
            if recorded != actual:
                self.error(
                    f"{name}: {ref_id} SHA1 mismatch "
                    f"(recorded {recorded[:12]}…, actual {actual[:12]}… "
                    f"for {target.path.name})"
                )
            ref_map[ref_id] = target

        # DocumentRef-x:SPDXRef-y 参照先の実在確認
        for related in doc.related:
            m = re.match(r"^(DocumentRef-[^:]+):(.+)$", related)
            if not m:
                continue
            ref_id, spdx_id = m.groups()
            target = ref_map.get(ref_id)
            if target is None:
                self.error(f"{name}: relationship references undeclared {ref_id}")
                continue
            self.checked += 1
            if spdx_id not in target.spdx_ids:
                self.error(
                    f"{name}: {spdx_id} not found in {target.path.name} ({ref_id})"
                )

        # 成果物チェックサム照合
        for pkg_name, recorded in doc.packages:
            artifact = self.artifact_files.get(pkg_name)
            if artifact is None or "SHA256" not in recorded:
                continue
            self.checked += 1
            if recorded["SHA256"] != sha256_of(artifact):
                self.error(
                    f"{name}: package {pkg_name} SHA256 mismatch with {artifact.name}"
                )

    def run(self) -> int:
        for doc in self.generated_json:
            self.verify_document(doc, self.index_json)
        for doc in self.generated_tag_value:
            self.verify_document(doc, self.index_tag_value)
        for message in self.errors:
            print(f"[verify] ERROR {message}")
        print(
            f"[verify] {len(self.generated_json)} documents x2 formats, "
            f"{self.checked} cross-checks, {len(self.errors)} errors"
        )
        return 1 if self.errors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--sbom-dir", required=True)
    args = parser.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    return Verifier(manifest, Path(args.sbom_dir)).run()


if __name__ == "__main__":
    raise SystemExit(main())
