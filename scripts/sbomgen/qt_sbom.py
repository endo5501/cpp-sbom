"""Qt 同梱 SBOM のパースと Qt6::<Module> の解決。

Qt は <install>/sbom/ に Qt リポジトリ単位 (qtbase, qt5compat, ...) の
SPDX 2.3 ドキュメントを同梱している。本モジュールはそれらをインデックス化し、
CMake ターゲット名 (例: "Qt6::Core") から

  - 属するドキュメント (ファイル / DocumentNamespace / ファイル SHA1)
  - モジュールパッケージの SPDXID

を解決する。照合は PackageName を主キーとし、SPDXID の命名規則
("-qt-module-") は同名衝突時の優先判定にのみ使う (命名規則は Qt の
内部実装でありバージョン間で変わり得るため)。

Qt は同じドキュメントをタグバリュー (.spdx) と JSON (.spdx.json) の両方で
同梱しており、DocumentNamespace と SPDXID は一致する。自分たちの SBOM も
両形式で出すため、ExternalDocumentRef の SHA1 は形式を揃えられるよう
両方解決する (JSON 版ドキュメントからは Qt の .spdx.json を参照する)。
パースは PackageName / SPDXID を持つタグバリュー版に対して行い、JSON 版は
SHA1 の取得先としてのみ使う — DocumentNamespace が一致しない (= 別ドキュメント
だった) 場合は採用せず、タグバリュー版の SHA1 にフォールバックする。
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

_QT_TARGET_PREFIX = "Qt6::"

# "qtbase-6.11.1.spdx" -> repo "qtbase"
_REPO_FROM_STEM = re.compile(r"^(?P<repo>.+?)-\d")

# JSON 版の DocumentNamespace 取り出し (巨大な Qt SBOM を全構文解析しない)
_JSON_NAMESPACE = re.compile(r'"documentNamespace"\s*:\s*"([^"]*)"')


@dataclass(frozen=True)
class QtModuleRef:
    """Qt モジュール 1 つ分の解決結果"""

    repo: str
    module: str
    document_file: Path
    document_namespace: str
    document_sha1: str
    package_spdx_id: str
    # 同梱の JSON 版ドキュメント (無い/名前空間不一致なら None、SHA1 は
    # タグバリュー版と同値になる)
    document_file_json: Path | None = None
    document_sha1_json: str = ""


def _sha1_of_file(path: Path) -> str:
    return hashlib.sha1(path.read_bytes()).hexdigest()


def _json_counterpart(spdx_file: Path, namespace: str) -> tuple[Path | None, str]:
    """"<name>.spdx" に対応する "<name>.spdx.json" を (パス, SHA1) で返す。

    存在しない、または DocumentNamespace が一致しない場合は (None, "")。
    """
    json_file = spdx_file.with_name(spdx_file.name + ".json")
    if not json_file.is_file():
        return None, ""
    # SHA1 は生バイト列に対して計算する (テキストで読むと改行変換で値が変わる)
    data = json_file.read_bytes()
    m = _JSON_NAMESPACE.search(data.decode("utf-8", errors="replace"))
    if m is None or m.group(1) != namespace:
        return None, ""
    return json_file, hashlib.sha1(data).hexdigest()


def _parse_tag_value(path: Path) -> tuple[str, list[tuple[str, str]]]:
    """タグバリュー .spdx から (DocumentNamespace, [(PackageName, SPDXID), ...]) を抽出"""
    namespace = ""
    packages: list[tuple[str, str]] = []
    pending_name: str | None = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("DocumentNamespace:"):
            namespace = line.split(":", 1)[1].strip()
        elif line.startswith("PackageName:"):
            pending_name = line.split(":", 1)[1].strip()
        elif line.startswith("SPDXID:") and pending_name is not None:
            packages.append((pending_name, line.split(":", 1)[1].strip()))
            pending_name = None
    return namespace, packages


class QtSbomIndex:
    def __init__(self, by_module: dict[str, list[QtModuleRef]]):
        self._by_module = by_module

    @classmethod
    def load(cls, sbom_dir: str | Path) -> "QtSbomIndex":
        sbom_dir = Path(sbom_dir)
        by_module: dict[str, list[QtModuleRef]] = {}
        for spdx_file in sorted(sbom_dir.glob("*.spdx")):
            # *.source.spdx は REUSE 由来のソース情報 (SPDX 2.1) — 解決対象外
            if spdx_file.name.endswith(".source.spdx"):
                continue
            m = _REPO_FROM_STEM.match(spdx_file.stem)
            repo = m.group("repo") if m else spdx_file.stem
            namespace, packages = _parse_tag_value(spdx_file)
            if not namespace:
                continue
            sha1 = _sha1_of_file(spdx_file)
            json_file, sha1_json = _json_counterpart(spdx_file, namespace)
            for pkg_name, spdx_id in packages:
                by_module.setdefault(pkg_name, []).append(
                    QtModuleRef(
                        repo=repo,
                        module=pkg_name,
                        document_file=spdx_file,
                        document_namespace=namespace,
                        document_sha1=sha1,
                        package_spdx_id=spdx_id,
                        document_file_json=json_file,
                        document_sha1_json=sha1_json or sha1,
                    )
                )
        return cls(by_module)

    def resolve(self, target: str) -> QtModuleRef | None:
        """CMake ターゲット名 (例 "Qt6::Core") をモジュールパッケージに解決する"""
        if not target.startswith(_QT_TARGET_PREFIX):
            return None
        module = target[len(_QT_TARGET_PREFIX):]
        candidates = self._by_module.get(module)
        if not candidates:
            return None
        # 同名パッケージが複数ある場合は qt-module 系 SPDXID を優先
        for ref in candidates:
            if "-qt-module-" in ref.package_spdx_id:
                return ref
        return candidates[0]
