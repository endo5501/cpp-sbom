"""ビルドマニフェスト (CMake が出力する JSON) から SPDX 2.3 を生成する。

各ドキュメントは JSON (.spdx.json) とタグバリュー (.spdx) の両形式で出力する。

生成物:
  - リポジトリ単位ドキュメント <repo>-<version>.spdx.json / .spdx
      EXE/DLL ごとに 1 Package (チェックサム付き)。依存は
        * Qt モジュール          -> ExternalDocumentRef + DYNAMIC_LINK
        * 受領 SBOM (vendorlib)  -> ExternalDocumentRef + DYNAMIC_LINK
        * 他リポジトリの成果物   -> ExternalDocumentRef + DYNAMIC_LINK
        * 静的ライブラリ (SQLite)-> 埋め込み Package + STATIC_LINK
      リンクグラフに現れない実行時ロード (LoadLibrary) のライブラリは
      ターゲットの runtime_deps として宣言され、受領ライブラリなら受領 SBOM、
      自前ビルドの成果物なら生成されるリポジトリドキュメントへの
      ExternalDocumentRef + DYNAMIC_LINK (RelationshipComment 付き) になる
      (同一リポジトリ内の成果物ならドキュメント内 DYNAMIC_LINK)。
      記録するのは各ターゲットの直接依存のみ。
  - 製品単位ドキュメント <product>-<version>.spdx.json / .spdx
      構成リポジトリ/受領 SBOM を ExternalDocumentRef で束ね DEPENDS_ON を張る。

ExternalDocumentRef の SHA1 は参照先ドキュメントファイルそのものに対して
計算する。SHA1 連鎖は形式ごとに自己完結させる: JSON 版は参照先の .spdx.json、
タグバリュー版は参照先の .spdx を指す。自リポジトリのドキュメントと Qt 同梱
SBOM はどちらも両形式あるためこれが効く。受領 SBOM も両形式を受領していれば
同様で、片方だけなら両形式から同じファイル (= 同じ SHA1) を参照する。
リポジトリ間参照があるため、依存されるリポジトリから先に生成する。
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from .qt_sbom import QtSbomIndex
from .tagvalue import dumps_tag_value, loads_tag_value, retarget_external_refs

TOOL_NAME = "cpp-sbom-generator"
TOOL_VERSION = "0.1.0"

# 2026年版SBOM最小要素の「SBOM生成コンテキスト」と「SBOMバージョン」。
# SPDX 2.3 に専用フィールドが無いため creationInfo.comment (タグバリューでは
# CreatorComment) に機械可読な key: value 行で記録する。本ツールは CMake の
# リンクグラフ (ビルド時情報) から生成するため、生成コンテキストは常に build。
SBOM_GENERATION_CONTEXT = "build"
SBOM_DOC_VERSION_INITIAL = "1.0.0"
_SBOM_VERSION_LINE = re.compile(r"^SBOM-Version: (\d+)\.(\d+)\.(\d+)$")


def make_creation_comment(sbom_version: str = SBOM_DOC_VERSION_INITIAL) -> str:
    return (
        f"SBOM-Version: {sbom_version}\n"
        f"SBOM-Generation-Context: {SBOM_GENERATION_CONTEXT}"
    )


def bump_sbom_version_comment(comment: str | None) -> str:
    """creationInfo.comment の SBOM-Version 行の patch を上げる。

    行が無い場合 (旧版生成器の SBOM) は初版 1.0.0 からの変更とみなし
    1.0.1 の行を先頭に加える。他の行は保持する。
    """
    lines = comment.splitlines() if comment else []
    for i, line in enumerate(lines):
        m = _SBOM_VERSION_LINE.match(line)
        if m:
            major, minor, patch = map(int, m.groups())
            lines[i] = f"SBOM-Version: {major}.{minor}.{patch + 1}"
            return "\n".join(lines)
    return "\n".join(["SBOM-Version: 1.0.1"] + lines)

# LoadLibrary 等で実行時ロードされる依存 (リンクグラフに現れない) に付ける
# RelationshipComment — リンク時の DYNAMIC_LINK と区別できるようにする
RUNTIME_LOAD_COMMENT = (
    "Loaded at runtime via LoadLibrary; not import-linked."
)

_ARTIFACT_TYPES = {"EXECUTABLE", "SHARED_LIBRARY", "MODULE_LIBRARY"}

# PrimaryPackagePurpose (SPDX 2.3 7.24) — CMake のターゲット種別から導出する。
# Qt 同梱 SBOM も実行ファイル (qt-tool) に APPLICATION、モジュール/プラグイン/
# 3rdparty に LIBRARY を付けており、それに揃える。
_PURPOSE_BY_TARGET_TYPE = {
    "EXECUTABLE": "APPLICATION",
    "SHARED_LIBRARY": "LIBRARY",
    "MODULE_LIBRARY": "LIBRARY",
}
# 静的リンクで埋め込まれる OSS (sbom_describe_package で宣言) の Package
_DESCRIBE_PURPOSE = "LIBRARY"
# 製品 (用途による組み合わせ) — ルート実行ファイルを束ねた成果物
_PRODUCT_PURPOSE = "APPLICATION"

_ID_SANITIZE = re.compile(r"[^A-Za-z0-9.\-]+")


def _sha1(path: Path) -> str:
    return hashlib.sha1(path.read_bytes()).hexdigest()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sanitize_id(name: str) -> str:
    return _ID_SANITIZE.sub("-", name)


def _package_id(name: str) -> str:
    return f"SPDXRef-Package-{_sanitize_id(name)}"


def _product_relationship(name: str, roots: set[str]) -> str:
    """製品パッケージから構成要素への Relationship 種別。

    ROOT_TARGETS に直接並べた構成要素は製品が同梱しているもの -> CONTAINS。
    そこからリンク / 実行時ロードで辿り着いた依存 -> DEPENDS_ON。
    """
    return "CONTAINS" if name in roots else "DEPENDS_ON"


# purl の最低限の形式: pkg:<type>/<name...> (type は英字始まり)
_PURL_FORM = re.compile(r"^pkg:[A-Za-z][A-Za-z0-9.+\-]*/[^/]")
# purl 各要素の percent-encode で素通しする文字 (英数は quote が常に素通し)
_PURL_SAFE = ".-_~"


def _purl_external_ref(locator: str) -> dict:
    return {
        "referenceCategory": "PACKAGE_MANAGER",
        "referenceType": "purl",
        "referenceLocator": locator,
    }


def _resolve_purl(
    explicit: str | None, namespace: str | None, name: str, version: str | None
) -> str | None:
    """明示 purl > PURL_NAMESPACE からの自動生成 (pkg:generic) > なし"""
    if explicit:
        if not _PURL_FORM.match(explicit):
            raise ValueError(f"invalid purl for {name!r}: {explicit!r}")
        return explicit
    if not namespace:
        return None
    segments = [quote(seg, safe=_PURL_SAFE) for seg in namespace.split("/") if seg]
    purl = "pkg:generic/" + "/".join([*segments, quote(name, safe=_PURL_SAFE)])
    if version and version != "NOASSERTION":
        purl += "@" + quote(version, safe=_PURL_SAFE)
    return purl


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def dumps_spdx(doc: dict) -> str:
    """SPDX ドキュメントの正規シリアライズ (生成器と再ハッシュツールで共有し、
    無変更ドキュメントがバイト一致 = 再ハッシュが冪等になるようにする)"""
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _load_spdx_document(path: Path) -> tuple[dict, bool]:
    """SPDX ドキュメントを JSON / タグバリューのどちらでも (dict, JSON か) で読む。

    形式は拡張子ではなく中身で判別する (受領 SBOM のファイル名は相手の
    都合で決まり、.spdx が JSON だったりその逆だったりするため)。
    """
    text = path.read_text(encoding="utf-8", errors="replace").lstrip("﻿")
    if text.lstrip().startswith("{"):
        return json.loads(text), True
    return loads_tag_value(text), False


class _ReceivedFile:
    """受領した SPDX 2.3 ドキュメントのファイル 1 つ (JSON またはタグバリュー)"""

    def __init__(self, path: Path):
        self.path = path
        self.doc, self.is_json = _load_spdx_document(path)
        self.namespace: str = self.doc["documentNamespace"]
        self.sha1 = _sha1(path)
        self.root_package_ids = self._find_root_packages()

    def _find_root_packages(self) -> list[str]:
        described = self.doc.get("documentDescribes") or [
            rel["relatedSpdxElement"]
            for rel in self.doc.get("relationships", [])
            if rel.get("relationshipType") == "DESCRIBES"
            and rel.get("spdxElementId") == "SPDXRef-DOCUMENT"
        ]
        if described:
            return described
        packages = self.doc.get("packages", [])
        if packages:
            return [packages[0]["SPDXID"]]
        raise ValueError(f"received SBOM has no packages: {self.doc.get('name')}")


class _ReceivedSbom:
    """受領した SPDX 2.3 ドキュメント (vendorlib 等)。

    JSON とタグバリューの両方を受領した場合は、自分たちの JSON 版から受領
    JSON を、タグバリュー版から受領タグバリューを参照する。片方しか無ければ
    両形式から同じファイル (= 同じ SHA1) を参照する。
    """

    def __init__(self, files: list[_ReceivedFile]):
        """files は DocumentNamespace が同じファイル群"""
        json_file = self._pick([f for f in files if f.is_json])
        tagvalue_file = self._pick([f for f in files if not f.is_json])
        primary = json_file or tagvalue_file
        self.namespace = primary.namespace
        self.sha1_json = primary.sha1
        self.sha1_tagvalue = (tagvalue_file or primary).sha1
        self.root_package_id = primary.root_package_ids[0]
        # Relationship は両形式で共通なので、ルートの SPDXID が一致している必要がある
        if tagvalue_file and self.root_package_id not in tagvalue_file.root_package_ids:
            raise ValueError(
                f"received SBOMs disagree on the root package: "
                f"{primary.path} describes {self.root_package_id}, but "
                f"{tagvalue_file.path} describes "
                f"{', '.join(tagvalue_file.root_package_ids)}"
            )
        root_name = next(
            (p["name"] for p in primary.doc.get("packages", [])
             if p["SPDXID"] == self.root_package_id),
            primary.path.stem,
        )
        self.doc_ref_id = f"DocumentRef-{_sanitize_id(root_name)}"

    @staticmethod
    def _pick(files: list[_ReceivedFile]) -> _ReceivedFile | None:
        """同じ形式のファイルから 1 つを選ぶ (内容が異なるものがあればエラー)"""
        for other in files[1:]:
            if other.sha1 != files[0].sha1:
                raise ValueError(
                    f"different received SBOMs of the same format share "
                    f"documentNamespace {other.namespace}: "
                    f"{files[0].path}, {other.path}"
                )
        return files[0] if files else None


def _load_received_sboms(externals: dict[str, dict]) -> dict[str, _ReceivedSbom]:
    """manifest の externals を {名前: 受領 SBOM} に読み込む。

    spdx_document はパス 1 つ、または同じドキュメントの JSON 版とタグバリュー版を
    並べたリスト。別々の名前で宣言されていても DocumentNamespace が同じなら
    1 つの受領 SBOM として扱う。
    """
    namespace_of: dict[str, str] = {}
    files_by_ns: dict[str, list[_ReceivedFile]] = {}
    for name, info in externals.items():
        paths = info["spdx_document"]
        if isinstance(paths, str):
            paths = [paths]
        if not paths:
            raise ValueError(f"no SPDX document given for received SBOM '{name}'")
        files = [_ReceivedFile(Path(p)) for p in paths]
        if len({f.namespace for f in files}) > 1:
            details = "\n".join(f"  {f.path}: {f.namespace}" for f in files)
            raise ValueError(
                f"received SBOMs of '{name}' are not the same document "
                f"(documentNamespace differs):\n{details}"
            )
        namespace_of[name] = files[0].namespace
        files_by_ns.setdefault(files[0].namespace, []).extend(files)
    sboms = {ns: _ReceivedSbom(files) for ns, files in files_by_ns.items()}
    return {name: sboms[ns] for name, ns in namespace_of.items()}


class _DocBuilder:
    """SPDX 2.3 JSON ドキュメント 1 つ分の組み立て"""

    def __init__(self, name: str, namespace: str, creators: list[str]):
        self.name = name
        self.namespace = namespace
        self.creators = creators
        self.packages: list[dict] = []
        self._package_ids: set[str] = set()
        self.relationships: list[dict] = []
        self._relationship_keys: set[tuple] = set()
        self.external_refs: dict[str, dict] = {}
        self.extracted_licenses: dict[str, dict] = {}

    def add_extracted_license(self, definition: dict) -> None:
        self.extracted_licenses.setdefault(definition["licenseId"], definition)

    def add_package(self, package: dict) -> None:
        if package["SPDXID"] not in self._package_ids:
            self._package_ids.add(package["SPDXID"])
            self.packages.append(package)

    def add_relationship(
        self, element: str, rel_type: str, related: str, comment: str | None = None
    ) -> None:
        key = (element, rel_type, related)
        if key not in self._relationship_keys:
            self._relationship_keys.add(key)
            relationship = {
                "spdxElementId": element,
                "relationshipType": rel_type,
                "relatedSpdxElement": related,
            }
            if comment:
                relationship["comment"] = comment
            self.relationships.append(relationship)

    def add_external_ref(self, doc_ref_id: str, namespace: str, sha1: str) -> None:
        existing = self.external_refs.get(doc_ref_id)
        if existing and existing["spdxDocument"] != namespace:
            # 黙って片方を捨てると、別ドキュメントへの参照にすり替わる
            raise ValueError(
                f"{doc_ref_id} is ambiguous in {self.name}: it refers to both "
                f"{existing['spdxDocument']} and {namespace} (if these are the "
                f"JSON and tag:value files of one received SBOM, their "
                f"documentNamespace must match; otherwise declare only one)"
            )
        self.external_refs.setdefault(
            doc_ref_id,
            {
                "externalDocumentId": doc_ref_id,
                "spdxDocument": namespace,
                "checksum": {"algorithm": "SHA1", "checksumValue": sha1},
            },
        )

    def to_dict(self) -> dict:
        doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": self.name,
            "documentNamespace": self.namespace,
            "creationInfo": {
                "created": _now_iso(),
                "creators": self.creators,
                "comment": make_creation_comment(),
            },
            "packages": self.packages,
            "relationships": self.relationships,
        }
        if self.external_refs:
            doc["externalDocumentRefs"] = [
                self.external_refs[k] for k in sorted(self.external_refs)
            ]
        if self.extracted_licenses:
            doc["hasExtractedLicensingInfos"] = [
                self.extracted_licenses[k] for k in sorted(self.extracted_licenses)
            ]
        return doc

    def write(
        self, out_dir: Path, doc_name: str, tagvalue_sha1_by_ns: dict[str, str]
    ) -> tuple[Path, Path]:
        """JSON とタグバリューの両形式を書き出し (json_path, tagvalue_path) を返す。

        tagvalue_sha1_by_ns は DocumentNamespace -> 参照先 .spdx の SHA1。
        タグバリュー版の ExternalDocumentRef はこちらを指す (形式ごとに
        SHA1 連鎖が自己完結する)。
        """
        doc = self.to_dict()
        json_path = out_dir / f"{doc_name}.spdx.json"
        json_path.write_text(dumps_spdx(doc), encoding="utf-8")
        tagvalue_path = out_dir / f"{doc_name}.spdx"
        tagvalue_path.write_text(
            dumps_tag_value(retarget_external_refs(doc, tagvalue_sha1_by_ns)),
            encoding="utf-8",
        )
        return json_path, tagvalue_path


class _Generator:
    def __init__(self, manifest: dict, out_dir: Path):
        self.manifest = manifest
        self.out_dir = out_dir
        self.supplier: str = manifest.get("supplier", "NOASSERTION")
        self.namespace_base: str = manifest["namespace_base"].rstrip("/")
        self.build_id: str = str(manifest.get("build_id", "local"))
        self.creators = [self.supplier, f"Tool: {TOOL_NAME}-{TOOL_VERSION}"]
        # 自社成果物・製品の purl 自動生成 (pkg:generic/<ns>/<name>@<version>)
        self.purl_namespace: str | None = manifest.get("purl_namespace") or None

        # 独自ライセンス定義 (LicenseRef-*) — 参照するドキュメントに埋め込む
        self.license_defs: dict[str, dict] = {}
        for lic in manifest.get("licenses", []):
            definition = {
                "licenseId": lic["id"],
                "extractedText": lic.get("text", "NOASSERTION"),
            }
            if lic.get("name"):
                definition["name"] = lic["name"]
            self.license_defs[lic["id"]] = definition

        qt_dir = manifest.get("qt_sbom_dir")
        self.qt_index = (
            QtSbomIndex.load(qt_dir)
            if qt_dir and Path(qt_dir).is_dir()
            else QtSbomIndex({})
        )

        self.targets: dict[str, dict] = {t["name"]: t for t in manifest["targets"]}
        self.received = _load_received_sboms(manifest.get("externals", {}))

        # リポジトリ -> 成果物ターゲット群
        self.repo_targets: dict[str, list[dict]] = {}
        for t in manifest["targets"]:
            if t["type"] in _ARTIFACT_TYPES:
                self.repo_targets.setdefault(t["repo"], []).append(t)

        # 生成済みリポジトリドキュメントの情報 (repo -> {...})
        self.generated: dict[str, dict] = {}
        # 生成済みドキュメントの DocumentNamespace -> タグバリュー版ファイルの SHA1
        self.tagvalue_sha1_by_ns: dict[str, str] = {}

    # ---- 依存解決 ------------------------------------------------------

    def _repo_of_target(self, name: str) -> str | None:
        t = self.targets.get(name)
        return t["repo"] if t else None

    def _repo_dependencies(self, repo: str) -> set[str]:
        """repo の成果物が直接依存する他リポジトリ成果物の repo 集合
        (リンク時依存に加え、実行時ロード (runtime_deps) の自前ターゲットも
        ExternalDocumentRef を張るため生成順に含める)"""
        deps: set[str] = set()
        for t in self.repo_targets.get(repo, []):
            for link in t.get("links", []) + t.get("runtime_deps", []):
                lt = self.targets.get(link)
                if lt and lt["type"] in _ARTIFACT_TYPES and lt["repo"] != repo:
                    deps.add(lt["repo"])
        return deps

    def _topo_repo_order(self) -> list[str]:
        """依存されるリポジトリが先に来る順序 (ExternalDocumentRef の SHA1 確定のため)"""
        order: list[str] = []
        visiting: set[str] = set()
        done: set[str] = set()

        def visit(repo: str) -> None:
            if repo in done:
                return
            if repo in visiting:
                raise ValueError(f"circular repository dependency involving '{repo}'")
            visiting.add(repo)
            for dep in sorted(self._repo_dependencies(repo)):
                visit(dep)
            visiting.discard(repo)
            done.add(repo)
            order.append(repo)

        for repo in sorted(self.repo_targets):
            visit(repo)
        return order

    # ---- 生成 -----------------------------------------------------------

    def _namespace(self, doc_name: str) -> str:
        seed = f"{self.namespace_base}/{doc_name}/{self.build_id}"
        return f"{self.namespace_base}/{doc_name}-{uuid.uuid5(uuid.NAMESPACE_URL, seed)}"

    def _describe_package_dict(self, describe: dict) -> dict:
        pkg = {
            "name": describe["name"],
            "SPDXID": _package_id(describe["name"]),
            # 提供主体不明は省略せず明示する (2026年版SBOM最小要素)
            "supplier": describe.get("supplier", "NOASSERTION"),
            "downloadLocation": describe.get("download", "NOASSERTION"),
            "filesAnalyzed": False,
            "licenseConcluded": describe.get("license", "NOASSERTION"),
            "licenseDeclared": describe.get("license", "NOASSERTION"),
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": _DESCRIBE_PURPOSE,
        }
        if describe.get("version"):
            pkg["versionInfo"] = describe["version"]
        external_refs = []
        if describe.get("purl"):
            external_refs.append(_purl_external_ref(describe["purl"]))
        if describe.get("cpe"):
            external_refs.append(
                {
                    "referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type",
                    "referenceLocator": describe["cpe"],
                }
            )
        if external_refs:
            pkg["externalRefs"] = external_refs
        return pkg

    def _artifact_package_dict(self, target: dict) -> dict:
        file = Path(target["file"])
        pkg = {
            "name": target["name"],
            "SPDXID": _package_id(target["name"]),
            "versionInfo": target.get("version", "NOASSERTION"),
            "supplier": self.supplier,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": target.get("license_concluded", "NOASSERTION"),
            "licenseDeclared": target.get("license_declared", "NOASSERTION"),
            "copyrightText": target.get("copyright", "NOASSERTION"),
            "packageFileName": file.name,
            "checksums": [
                {"algorithm": "SHA1", "checksumValue": _sha1(file)},
                {"algorithm": "SHA256", "checksumValue": _sha256(file)},
            ],
        }
        purpose = _PURPOSE_BY_TARGET_TYPE.get(target["type"])
        if purpose:
            pkg["primaryPackagePurpose"] = purpose
        purl = _resolve_purl(
            target.get("purl"), self.purl_namespace, target["name"], target.get("version")
        )
        if purl:
            pkg["externalRefs"] = [_purl_external_ref(purl)]
        return pkg

    def _add_received_ref(self, doc: _DocBuilder, received: _ReceivedSbom) -> str:
        """受領 SBOM への ExternalDocumentRef を加え、ルートパッケージの参照を返す"""
        doc.add_external_ref(
            received.doc_ref_id, received.namespace, received.sha1_json
        )
        self.tagvalue_sha1_by_ns[received.namespace] = received.sha1_tagvalue
        return f"{received.doc_ref_id}:{received.root_package_id}"

    def _add_link(
        self, doc: _DocBuilder, from_pkg_id: str, link: str, repo: str,
        visited_static: set[str],
    ) -> None:
        """成果物パッケージ from_pkg_id の直接依存 link 1 件をドキュメントに反映"""
        # 1) Qt モジュール (Qt も両形式を同梱するので形式ごとに参照先を揃える)
        qt_ref = self.qt_index.resolve(link)
        if qt_ref is not None:
            doc_ref = f"DocumentRef-{_sanitize_id(qt_ref.repo)}"
            doc.add_external_ref(
                doc_ref, qt_ref.document_namespace, qt_ref.document_sha1_json
            )
            self.tagvalue_sha1_by_ns[qt_ref.document_namespace] = qt_ref.document_sha1
            doc.add_relationship(
                from_pkg_id, "DYNAMIC_LINK", f"{doc_ref}:{qt_ref.package_spdx_id}"
            )
            return

        # 2) 受領 SBOM 付きバイナリ (vendorlib)
        received = self.received.get(link)
        if received is not None:
            doc.add_relationship(
                from_pkg_id,
                "DYNAMIC_LINK",
                self._add_received_ref(doc, received),
            )
            return

        # 3) マニフェスト内の他ターゲット
        lt = self.targets.get(link)
        if lt is None:
            return  # システムライブラリ等 — SBOM 対象外

        if lt["type"] == "STATIC_LIBRARY":
            # 静的ライブラリは成果物に埋め込まれる: describe があれば
            # Package として埋め込み STATIC_LINK。その先の直接依存も
            # 成果物側に畳み込む (静的リンクで実体が取り込まれるため)。
            if link in visited_static:
                return
            visited_static.add(link)
            describe = lt.get("describe")
            if describe:
                pkg = self._describe_package_dict(describe)
                doc.add_package(pkg)
                doc.add_relationship(from_pkg_id, "STATIC_LINK", pkg["SPDXID"])
            for sub_link in lt.get("links", []):
                self._add_link(doc, from_pkg_id, sub_link, repo, visited_static)
            return

        if lt["type"] in _ARTIFACT_TYPES:
            if lt["repo"] == repo:
                # 同一リポジトリ内の成果物間依存
                doc.add_relationship(
                    from_pkg_id, "DYNAMIC_LINK", _package_id(lt["name"])
                )
            else:
                info = self.generated[lt["repo"]]
                doc_ref = f"DocumentRef-{_sanitize_id(lt['repo'])}"
                doc.add_external_ref(doc_ref, info["namespace"], info["sha1"])
                doc.add_relationship(
                    from_pkg_id,
                    "DYNAMIC_LINK",
                    f"{doc_ref}:{_package_id(lt['name'])}",
                )

    def _add_runtime_dep(
        self, doc: _DocBuilder, from_pkg_id: str, name: str, repo: str
    ) -> None:
        """LoadLibrary 等で実行時ロードされるライブラリへの参照を張る。

        リンクグラフに現れないため manifest の runtime_deps で明示宣言される。
        依存先は 2 種類:
          * 受領ライブラリ (externals)   -> 受領 SBOM への ExternalDocumentRef
          * 自前ビルドの成果物 (targets) -> 本ツールが生成するリポジトリ
            ドキュメントへの ExternalDocumentRef (同一リポジトリ内なら
            ドキュメント内参照)
        いずれも DYNAMIC_LINK とし、リンク時依存と区別できるよう
        RelationshipComment を付ける。
        """
        received = self.received.get(name)
        if received is not None:
            doc.add_relationship(
                from_pkg_id,
                "DYNAMIC_LINK",
                self._add_received_ref(doc, received),
                comment=RUNTIME_LOAD_COMMENT,
            )
            return

        lt = self.targets.get(name)
        if lt is None:
            raise ValueError(
                f"runtime dependency '{name}' not found in manifest "
                f"externals (received SBOM) or targets (self-built artifact)"
            )
        if lt["type"] not in _ARTIFACT_TYPES:
            raise ValueError(
                f"runtime dependency '{name}' is a {lt['type']} — only "
                f"runtime-loadable artifacts (EXE/DLL) can be declared"
            )
        if lt["repo"] == repo:
            doc.add_relationship(
                from_pkg_id,
                "DYNAMIC_LINK",
                _package_id(lt["name"]),
                comment=RUNTIME_LOAD_COMMENT,
            )
        else:
            info = self.generated[lt["repo"]]
            doc_ref = f"DocumentRef-{_sanitize_id(lt['repo'])}"
            doc.add_external_ref(doc_ref, info["namespace"], info["sha1"])
            doc.add_relationship(
                from_pkg_id,
                "DYNAMIC_LINK",
                f"{doc_ref}:{_package_id(lt['name'])}",
                comment=RUNTIME_LOAD_COMMENT,
            )

    def _embed_referenced_license_defs(self, doc: _DocBuilder) -> None:
        """ドキュメント内のパッケージが参照する LicenseRef-* の定義を埋め込む
        (SPDX 2.3 では LicenseRef を使うドキュメント内に定義が必要)"""
        if not self.license_defs:
            return
        for pkg in doc.packages:
            for field in ("licenseConcluded", "licenseDeclared"):
                expr = pkg.get(field, "")
                for ref in re.findall(r"LicenseRef-[A-Za-z0-9.\-]+", expr):
                    definition = self.license_defs.get(ref)
                    if definition:
                        doc.add_extracted_license(definition)

    def _generate_repo_doc(self, repo: str) -> list[Path]:
        targets = self.repo_targets[repo]
        version = targets[0].get("version", "0")
        doc_name = f"{repo}-{version}"
        doc = _DocBuilder(doc_name, self._namespace(doc_name), self.creators)

        for target in targets:
            pkg = self._artifact_package_dict(target)
            doc.add_package(pkg)
            doc.add_relationship("SPDXRef-DOCUMENT", "DESCRIBES", pkg["SPDXID"])
            for link in target.get("links", []):
                self._add_link(doc, pkg["SPDXID"], link, repo, visited_static=set())
            for name in target.get("runtime_deps", []):
                self._add_runtime_dep(doc, pkg["SPDXID"], name, repo)

        self._embed_referenced_license_defs(doc)
        json_file, tagvalue_file = doc.write(
            self.out_dir, doc_name, self.tagvalue_sha1_by_ns
        )
        self.generated[repo] = {
            "file": json_file,
            "namespace": doc.namespace,
            "sha1": _sha1(json_file),
            "doc_name": doc_name,
        }
        self.tagvalue_sha1_by_ns[doc.namespace] = _sha1(tagvalue_file)
        return [json_file, tagvalue_file]

    # ---- 製品ドキュメント ------------------------------------------------

    def _product_closure(
        self, product_name: str, root_targets: list[str]
    ) -> tuple[list[dict], list[str], set[str]]:
        """ルートから直接依存を辿った推移的閉包
        -> (成果物ターゲット列, 受領 SBOM リンク名列, ルート名の集合)

        ルートは製品が同梱する構成要素 (CONTAINS)、そこから辿り着いた依存は
        DEPENDS_ON と区別するため、ルート名の集合も返す。

        ルートは必ず解決できなければならない — 解決できないルートは製品から
        構成要素が丸ごと欠落することを意味するので、黙って捨てずにエラーに
        する。閉組の途中で現れる未知の名前 (Qt6::Core 等、SBOM 対象外の
        リンク先) は従来どおり無視する。
        """
        roots = set(root_targets)
        artifacts: list[dict] = []
        received: list[str] = []
        seen: set[str] = set()
        queue = list(root_targets)
        while queue:
            name = queue.pop(0)
            if name in seen:
                continue
            seen.add(name)
            if name in self.received:
                received.append(name)
                continue
            t = self.targets.get(name)
            if t is None:
                if name in roots:
                    raise ValueError(
                        f"product '{product_name}': root target '{name}' is neither "
                        "a registered target (sbom_add_target) nor a received SBOM "
                        "(externals). If it is a received binary, make sure its "
                        "SBOM_SPDX_DOCUMENT property is visible where "
                        "sbom_add_product is called (IMPORTED GLOBAL)."
                    )
                continue
            if t["type"] in _ARTIFACT_TYPES:
                artifacts.append(t)
            queue.extend(t.get("links", []))
            queue.extend(t.get("runtime_deps", []))
        return artifacts, received, roots

    def _generate_product_doc(self, product: dict) -> list[Path]:
        name = product["name"]
        version = product.get("version", "0")
        doc_name = f"{name}-{version}"
        doc = _DocBuilder(doc_name, self._namespace(doc_name), self.creators)

        product_pkg_id = _package_id(name)
        product_pkg = {
            "name": name,
            "SPDXID": product_pkg_id,
            "versionInfo": version,
            "supplier": self.supplier,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": _PRODUCT_PURPOSE,
        }
        purl = _resolve_purl(product.get("purl"), self.purl_namespace, name, version)
        if purl:
            product_pkg["externalRefs"] = [_purl_external_ref(purl)]
        doc.add_package(product_pkg)
        doc.add_relationship("SPDXRef-DOCUMENT", "DESCRIBES", product_pkg_id)

        artifacts, received_names, roots = self._product_closure(
            name, product["root_targets"]
        )
        for target in artifacts:
            info = self.generated[target["repo"]]
            doc_ref = f"DocumentRef-{_sanitize_id(target['repo'])}"
            doc.add_external_ref(doc_ref, info["namespace"], info["sha1"])
            doc.add_relationship(
                product_pkg_id,
                _product_relationship(target["name"], roots),
                f"{doc_ref}:{_package_id(target['name'])}",
            )
        for link_name in received_names:
            doc.add_relationship(
                product_pkg_id,
                _product_relationship(link_name, roots),
                self._add_received_ref(doc, self.received[link_name]),
            )

        self._embed_referenced_license_defs(doc)
        json_file, tagvalue_file = doc.write(
            self.out_dir, doc_name, self.tagvalue_sha1_by_ns
        )
        self.tagvalue_sha1_by_ns[doc.namespace] = _sha1(tagvalue_file)
        return [json_file, tagvalue_file]

    # ---- エントリポイント -------------------------------------------------

    def run(self) -> list[Path]:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []
        for repo in self._topo_repo_order():
            written.extend(self._generate_repo_doc(repo))
        for product in self.manifest.get("products", []):
            written.extend(self._generate_product_doc(product))
        return written


def generate_sboms(manifest: dict, out_dir: str | Path) -> list[Path]:
    """マニフェストから SPDX ドキュメント群を生成し、書き出したパスを返す"""
    return _Generator(manifest, Path(out_dir)).run()
