"""SPDX 2.3 ドキュメント (JSON と同じ dict 表現) のタグバリュー直列化と読み込み。

生成器は同一ドキュメントを JSON (.spdx.json) とタグバリュー (.spdx) の
両形式で出力する。Qt 同梱 SBOM がタグバリューであるように、タグバリューを
前提とするツールチェーンにもそのまま渡せるようにするため。

両形式の違いは ExternalDocumentRef の SHA1 だけ:
参照先ドキュメントもまた 2 ファイル存在するため、SHA1 連鎖が形式ごとに
自己完結する (タグバリュー一式だけを受け取った相手でも検証できる) よう
retarget_external_refs で参照先の .spdx のハッシュに差し替えてから書き出す。

タグ順序は SPDX 公式ツール (spdx-tools) のタグバリューライタに合わせる。

逆方向 (loads_tag_value) は、受領 SBOM がタグバリュー形式でのみ提供された
場合に使う。参照を張るのに必要な最小限 (DocumentNamespace / Package の
名前と SPDXID / Relationship) だけを JSON と同じ dict 表現へ読み込む。

本モジュールは標準ライブラリのみで動作する。
"""

from __future__ import annotations

import copy

# パッケージ ExternalRef のカテゴリはタグバリューではハイフン区切り
# (JSON は PACKAGE_MANAGER、タグバリューは PACKAGE-MANAGER)
_CATEGORY_TAG = str.maketrans({"_": "-"})


def retarget_external_refs(doc: dict, sha1_by_namespace: dict[str, str]) -> dict:
    """externalDocumentRefs の SHA1 を DocumentNamespace 単位で差し替えたコピーを返す。

    sha1_by_namespace に無い参照先 (Qt 同梱 SBOM・受領 SBOM など、1 形式しか
    存在しないドキュメント) はそのまま。元の doc は変更しない。
    """
    refs = doc.get("externalDocumentRefs")
    if not refs or not sha1_by_namespace:
        return doc
    out = copy.deepcopy(doc)
    for ref in out["externalDocumentRefs"]:
        sha1 = sha1_by_namespace.get(ref["spdxDocument"])
        if sha1 is not None:
            ref["checksum"]["checksumValue"] = sha1
    return out


def _value(lines: list[str], tag: str, value) -> None:
    """値があればタグ行を出力する (複数行の値は <text> で囲む)"""
    if value is None or value == "":
        return
    if isinstance(value, str) and "\n" in value:
        lines.append(f"{tag}: <text>{value}</text>")
    else:
        lines.append(f"{tag}: {value}")


def _write_creation_info(lines: list[str], doc: dict) -> None:
    lines.append("## Document Information")
    _value(lines, "SPDXVersion", doc.get("spdxVersion"))
    _value(lines, "DataLicense", doc.get("dataLicense"))
    _value(lines, "SPDXID", doc.get("SPDXID"))
    _value(lines, "DocumentName", doc.get("name"))
    _value(lines, "DocumentNamespace", doc.get("documentNamespace"))
    _value(lines, "DocumentComment", doc.get("comment"))

    refs = doc.get("externalDocumentRefs", [])
    if refs:
        lines.append("")
        lines.append("## External Document References")
        for ref in refs:
            checksum = ref["checksum"]
            _value(
                lines,
                "ExternalDocumentRef",
                f"{ref['externalDocumentId']} {ref['spdxDocument']} "
                f"{checksum['algorithm']}: {checksum['checksumValue']}",
            )

    creation = doc.get("creationInfo", {})
    lines.append("")
    lines.append("## Creation Information")
    _value(lines, "LicenseListVersion", creation.get("licenseListVersion"))
    for creator in creation.get("creators", []):
        _value(lines, "Creator", creator)
    _value(lines, "Created", creation.get("created"))
    _value(lines, "CreatorComment", creation.get("comment"))


def _write_package(lines: list[str], pkg: dict) -> None:
    lines.append("## Package Information")
    _value(lines, "PackageName", pkg.get("name"))
    _value(lines, "SPDXID", pkg.get("SPDXID"))
    _value(lines, "PackageVersion", pkg.get("versionInfo"))
    _value(lines, "PackageFileName", pkg.get("packageFileName"))
    _value(lines, "PackageSupplier", pkg.get("supplier"))
    _value(lines, "PackageOriginator", pkg.get("originator"))
    _value(lines, "PackageDownloadLocation", pkg.get("downloadLocation"))
    if "filesAnalyzed" in pkg:
        _value(lines, "FilesAnalyzed", str(pkg["filesAnalyzed"]).lower())
    for checksum in pkg.get("checksums", []):
        _value(
            lines,
            "PackageChecksum",
            f"{checksum['algorithm']}: {checksum['checksumValue']}",
        )
    _value(lines, "PackageHomePage", pkg.get("homepage"))
    _value(lines, "PackageSourceInfo", pkg.get("sourceInfo"))
    _value(lines, "PackageLicenseConcluded", pkg.get("licenseConcluded"))
    for license_info in pkg.get("licenseInfoFromFiles", []):
        _value(lines, "PackageLicenseInfoFromFiles", license_info)
    _value(lines, "PackageLicenseDeclared", pkg.get("licenseDeclared"))
    _value(lines, "PackageLicenseComments", pkg.get("licenseComments"))
    _value(lines, "PackageCopyrightText", pkg.get("copyrightText"))
    _value(lines, "PackageSummary", pkg.get("summary"))
    _value(lines, "PackageDescription", pkg.get("description"))
    _value(lines, "PackageComment", pkg.get("comment"))
    for ref in pkg.get("externalRefs", []):
        category = ref["referenceCategory"].translate(_CATEGORY_TAG)
        _value(
            lines,
            "ExternalRef",
            f"{category} {ref['referenceType']} {ref['referenceLocator']}",
        )
        _value(lines, "ExternalRefComment", ref.get("comment"))
    _value(lines, "PrimaryPackagePurpose", pkg.get("primaryPackagePurpose"))


def _write_extracted_license(lines: list[str], info: dict) -> None:
    _value(lines, "LicenseID", info.get("licenseId"))
    _value(lines, "ExtractedText", info.get("extractedText"))
    _value(lines, "LicenseName", info.get("name"))
    for cross_ref in sorted(info.get("seeAlsos", [])):
        _value(lines, "LicenseCrossReference", cross_ref)
    _value(lines, "LicenseComment", info.get("comment"))


def dumps_tag_value(doc: dict) -> str:
    """SPDX 2.3 ドキュメント (dict) をタグバリュー形式の文字列へ直列化する"""
    lines: list[str] = []
    _write_creation_info(lines, doc)

    for pkg in doc.get("packages", []):
        lines.append("")
        _write_package(lines, pkg)

    extracted = doc.get("hasExtractedLicensingInfos", [])
    if extracted:
        lines.append("")
        lines.append("## License Information")
        for info in extracted:
            lines.append("")
            _write_extracted_license(lines, info)

    relationships = doc.get("relationships", [])
    if relationships:
        lines.append("")
        lines.append("## Relationships")
        for rel in relationships:
            _value(
                lines,
                "Relationship",
                f"{rel['spdxElementId']} {rel['relationshipType']} "
                f"{rel['relatedSpdxElement']}",
            )
            _value(lines, "RelationshipComment", rel.get("comment"))

    return "\n".join(lines) + "\n"


# ---- タグバリュー -> dict ------------------------------------------------


def _tag_lines(text: str):
    """タグ行を (tag, value) で返す (<text> ブロックの中身とコメント行は読み飛ばす)"""
    in_text = False
    for line in text.splitlines():
        if in_text:
            in_text = "</text>" not in line
            continue
        tag, sep, value = line.partition(":")
        if not sep or tag.lstrip().startswith("#"):
            continue
        value = value.strip()
        if value.startswith("<text>") and "</text>" not in value:
            in_text = True
        yield tag.strip(), value


def loads_tag_value(text: str) -> dict:
    """タグバリュー形式の SPDX ドキュメントを JSON と同じ dict 表現へ読み込む。

    受領 SBOM への参照を張るのに必要な最小限だけを取り出す:
    documentNamespace / name / packages (name, SPDXID, versionInfo) /
    relationships。ファイル情報やライセンス本文は読まない。

    SPDXID はドキュメント・Package・File のどのセクションにも現れるため、
    直前のセクション開始タグ (PackageName / FileName / LicenseID) を見て
    帰属先を決める。
    """
    doc: dict = {"packages": [], "relationships": []}
    section = "document"
    for tag, value in _tag_lines(text):
        if tag == "SPDXVersion":
            doc["spdxVersion"] = value
        elif tag == "DataLicense":
            doc["dataLicense"] = value
        elif tag == "DocumentName":
            doc["name"] = value
        elif tag == "DocumentNamespace":
            doc["documentNamespace"] = value
        elif tag == "PackageName":
            section = "package"
            doc["packages"].append({"name": value})
        elif tag == "FileName":
            section = "file"
        elif tag == "LicenseID":
            section = "license"
        elif tag == "SPDXID":
            if section == "package" and doc["packages"]:
                doc["packages"][-1]["SPDXID"] = value
            elif section == "document":
                doc["SPDXID"] = value
        elif tag == "PackageVersion" and section == "package" and doc["packages"]:
            doc["packages"][-1]["versionInfo"] = value
        elif tag == "Relationship":
            element, rel_type, related = value.split(None, 2)
            doc["relationships"].append(
                {
                    "spdxElementId": element,
                    "relationshipType": rel_type,
                    "relatedSpdxElement": related.strip(),
                }
            )
            section = "relationship"
        elif tag == "RelationshipComment" and doc["relationships"]:
            doc["relationships"][-1]["comment"] = value
    return doc
