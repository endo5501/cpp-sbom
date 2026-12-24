import hashlib
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

# 実機の Qt インストール (存在すれば統合テストで使用)
REAL_QT_SBOM_DIR = Path("C:/Qt/6.11.1/msvc2022_64/sbom")


def sha1_of(path: Path) -> str:
    return hashlib.sha1(Path(path).read_bytes()).hexdigest()


def sha256_of(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@pytest.fixture
def qt_sbom_dir() -> Path:
    return FIXTURES / "qt-sbom"


@pytest.fixture
def vendor_sbom_file() -> Path:
    return FIXTURES / "vendorlib-1.2.3.spdx.json"


@pytest.fixture
def vendor_sbom_tagvalue_file() -> Path:
    # vendor_sbom_file と同じドキュメントのタグバリュー版 (両形式を受領した場合)
    return FIXTURES / "vendorlib-1.2.3.spdx"


@pytest.fixture
def dynlib_sbom_file() -> Path:
    # LoadLibrary で実行時ロードされる受領ライブラリ (lib 無し・リンクしない) の SBOM
    return FIXTURES / "dynlib-0.5.0.spdx.json"


@pytest.fixture
def extlib_sbom_file() -> Path:
    # タグバリュー形式でのみ受領したライブラリの SBOM (JSON 版は存在しない)
    return FIXTURES / "extlib-3.1.0.spdx"


@pytest.fixture
def exttool_sbom_file() -> Path:
    # 別部署から受領した同梱ツール (実行ファイル) の SBOM (タグバリュー形式)
    return FIXTURES / "exttool-1.0.0.spdx"
