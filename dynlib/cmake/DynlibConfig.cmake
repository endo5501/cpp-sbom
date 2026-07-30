# 受領バイナリ (dynlib.dll) を実行時ロード用ターゲットとして定義する。
# .lib が無いのでリンクはできない — INTERFACE IMPORTED としてヘッダの
# include ディレクトリだけを伝播し、DLL 本体は利用側が LoadLibrary でロードする。
# 受領 SBOM は SBOM_SPDX_DOCUMENT プロパティで紐付け、利用側が
# sbom_add_runtime_dependency(<tgt> TARGETS Dynlib::dynlib) で参照を張る。

if(TARGET Dynlib::dynlib)
    return()
endif()

get_filename_component(_dynlib_root "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)

add_library(Dynlib::dynlib INTERFACE IMPORTED)
set_target_properties(Dynlib::dynlib PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${_dynlib_root}/include"
    SBOM_SPDX_DOCUMENT            "${_dynlib_root}/sbom/dynlib-0.5.0.spdx.json"
)

# 実行時に成果物と同じ場所へ配置する DLL (利用側のコピー処理向け)
set(Dynlib_DLL "${_dynlib_root}/bin/dynlib.dll")

unset(_dynlib_root)
