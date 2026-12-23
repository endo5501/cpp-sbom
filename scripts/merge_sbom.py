#!/usr/bin/env python3
"""CLI: 生成済み SBOM 群を製品ごとに 1 ファイルへマージする。

自社生成の SBOM だけを取り込み、Qt・受領 SBOM への参照は残す。
コード署名する場合は rehash_sbom.py の後に実行する。
標準ライブラリのみで動作する。

usage:
  python merge_sbom.py --sbom-dir <dir> --out-dir <dir> [--product <name>]...
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sbomgen.merge import merge_sboms


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom-dir", required=True,
                        help="生成済み SPDX ドキュメント群のディレクトリ")
    parser.add_argument("--out-dir", required=True,
                        help="出力先 (--sbom-dir とは別のディレクトリ)")
    parser.add_argument("--product", action="append", metavar="NAME",
                        help="対象の製品名 (複数指定可。省略時は全製品)")
    args = parser.parse_args()

    try:
        summary = merge_sboms(args.sbom_dir, args.out_dir, args.product)
    except ValueError as e:
        print(f"[merge] ERROR {e}", file=sys.stderr)
        return 1
    for path in summary["written"]:
        print(f"[merge] wrote {path}")
    for name, namespaces in summary["external_documents"].items():
        for namespace in namespaces:
            print(f"[merge] {name}: still references {namespace}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
