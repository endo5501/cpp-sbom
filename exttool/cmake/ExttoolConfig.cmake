# 別部署から受領した同梱ツール (exttool.exe) を IMPORTED ターゲットとして定義する。
#
# vendorlib (リンク受領) や dynlib (LoadLibrary 受領) と違い、このツールは
# 製品にファイルとして同梱するだけで、リンクも実行時ロードもしない。
# したがってリンクグラフには一切現れず、sbom_add_target の走査では拾えない —
# sbom_add_product の ROOT_TARGETS に直接並べて宣言する。
#
# GLOBAL が必須: IMPORTED ターゲットは既定でディレクトリスコープなので、
# GLOBAL を付けないとトップレベルの sbom_add_product から見えない。
#
# (このリポジトリはデモのため exttool.exe はダミーファイル。実運用では
#  別部署から受領した実バイナリを置く。)

if(TARGET Exttool::exttool)
    return()
endif()

get_filename_component(_exttool_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)

add_executable(Exttool::exttool IMPORTED GLOBAL)
set_target_properties(Exttool::exttool PROPERTIES
    IMPORTED_LOCATION  "${_exttool_root}/bin/exttool.exe"
    # 受領した SBOM (SPDX 2.3 タグバリュー形式)
    SBOM_SPDX_DOCUMENT "${_exttool_root}/sbom/exttool-1.0.0.spdx"
)

unset(_exttool_root)
