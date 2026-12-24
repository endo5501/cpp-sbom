# Sbom.cmake — ビルド成果物 (EXE/DLL) の SPDX 2.3 SBOM 生成モジュール
#
# 各ドキュメントは JSON (<name>.spdx.json) とタグバリュー (<name>.spdx) の
# 両形式で出力される。ExternalDocumentRef の SHA1 連鎖は形式ごとに自己完結し、
# Qt 同梱 SBOM も両形式あるため参照先の形式を揃える。
#
# 使い方 (各リポジトリの CMakeLists.txt):
#   sbom_add_target(<tgt>
#       [LICENSE_DECLARED <SPDX式>]    宣言ライセンス (LicenseRef-* 可)
#       [LICENSE_CONCLUDED <SPDX式>]   結論ライセンス
#       [COPYRIGHT <text>]             著作権表記
#       [PURL <purl>])                 purl (未指定時は sbom_finalize の
#                                      PURL_NAMESPACE から自動生成)
#                                      EXE/DLL を SBOM 対象として登録
#   sbom_describe_package(<tgt> ...)   静的リンクされる OSS のメタデータ宣言
#   sbom_declare_external(<tgt> SPDX_DOCUMENT <path> [<path>])
#                                      受領バイナリに受領 SBOM を紐付け。
#                                      JSON 版とタグバリュー版の両方を受領した
#                                      場合は 2 つ並べる (順不同)
#                                      (Config.cmake 側で SBOM_SPDX_DOCUMENT
#                                       プロパティを設定してもよい)
#   sbom_add_runtime_dependency(<tgt> [TARGETS <tgts...>]
#                                     [SPDX_DOCUMENTS <paths...>])
#                                      LoadLibrary 等で実行時ロードされる
#                                      ライブラリ (リンクグラフに現れない) を
#                                      宣言する。TARGETS は
#                                        * SBOM_SPDX_DOCUMENT プロパティ付きの
#                                          受領ターゲット -> 受領 SBOM への参照
#                                        * 自前ビルドの成果物ターゲット
#                                          (sbom_add_target で登録) -> 生成される
#                                          リポジトリドキュメントへの参照
#                                      SPDX_DOCUMENTS は受領 SBOM のパス直接指定。
#                                      いずれも DYNAMIC_LINK
#                                      (RelationshipComment 付き) になる
# 使い方 (トップレベル):
#   sbom_define_license(ID LicenseRef-MyCompany-Proprietary
#       [NAME <表示名>] TEXT <本文> | TEXT_FILE <パス>)
#                                      独自ライセンス定義。参照するドキュメントに
#                                      hasExtractedLicensingInfos として埋め込まれる
#   sbom_add_product(NAME <n> VERSION <v> [PURL <purl>] ROOT_TARGETS <tgts...>)
#                                      製品を定義する。ROOT_TARGETS には
#                                      自前ビルドの成果物ターゲットのほか、
#                                      リンクも実行時ロードもしないが製品に
#                                      同梱する受領バイナリ (SBOM_SPDX_DOCUMENT
#                                      付きの IMPORTED GLOBAL ターゲット) も
#                                      並べられる。ルートは CONTAINS、そこから
#                                      辿った依存は DEPENDS_ON になる
#   sbom_finalize(SUPPLIER <org> SUPPLIER_URL <url> [OUTPUT_DIR <dir>]
#                 [NAMESPACE_BASE <uri>] [QT_SBOM_DIR <dir>]
#                 [PURL_NAMESPACE <ns>])
#                                      PURL_NAMESPACE 指定時、PURL 未指定の
#                                      自社成果物・製品に
#                                      pkg:generic/<ns>/<name>@<version> を付与
#
# `ninja sbom` (または cmake --build . --target sbom) で全成果物のビルド後に
# Python 生成器 (scripts/generate_sbom.py, 標準ライブラリのみ) を実行する。
#
# CI からはビルド識別子を -DSBOM_BUILD_ID=<id> で渡す (DocumentNamespace の
# 一意性に使われる。未指定時は "local")。

include_guard(GLOBAL)

set(SBOM_BUILD_ID "local" CACHE STRING "Build identifier used for SBOM document namespaces")

set(_SBOM_MODULE_DIR "${CMAKE_CURRENT_LIST_DIR}")

define_property(GLOBAL PROPERTY SBOM_TARGETS
    BRIEF_DOCS "Targets registered for SBOM generation")
define_property(GLOBAL PROPERTY SBOM_PRODUCTS
    BRIEF_DOCS "Product definitions: name|version|root;targets")
define_property(GLOBAL PROPERTY SBOM_EXTERNALS
    BRIEF_DOCS "Received-SBOM targets: name|spdx-document-path[|path]")
define_property(GLOBAL PROPERTY SBOM_LICENSES
    BRIEF_DOCS "Custom license definition ids (LicenseRef-*)")

# JSON 文字列値のエスケープ (ライセンス本文の改行・引用符等)
function(_sbom_json_escape out_var input)
    string(REPLACE "\\" "\\\\" _escaped "${input}")
    string(REPLACE "\"" "\\\"" _escaped "${_escaped}")
    string(REPLACE "\t" "\\t" _escaped "${_escaped}")
    string(REPLACE "\r" "" _escaped "${_escaped}")
    string(REPLACE "\n" "\\n" _escaped "${_escaped}")
    set(${out_var} "${_escaped}" PARENT_SCOPE)
endfunction()

# 明示指定 purl の簡易形式チェック (pkg:<type>/<name...>)
function(_sbom_check_purl caller purl)
    if(purl AND NOT purl MATCHES "^pkg:[A-Za-z][A-Za-z0-9.+-]*/[^/]")
        message(FATAL_ERROR "${caller}: invalid PURL '${purl}' "
            "(expected pkg:<type>/<namespace>/<name>@<version>)")
    endif()
endfunction()

# 受領 SBOM のパス (JSON 版とタグバリュー版の 2 つまで) を externals に登録する。
# リストのまま APPEND すると別要素に分かれるため "|" で連結する。
function(_sbom_register_external name)
    list(JOIN ARGN "|" _docs)
    set_property(GLOBAL APPEND PROPERTY SBOM_EXTERNALS "${name}|${_docs}")
endfunction()

# EXE/DLL を SBOM 対象として登録する。
# リポジトリ名 = 呼び出し元の PROJECT_NAME、バージョン = PROJECT_VERSION。
# 受領 SBOM 付きの IMPORTED ターゲット (Vendorlib 等) はディレクトリスコープの
# ため sbom_finalize からは見えないことがある — ここ (リンク元と同じスコープ)
# で externals として収集する。
function(sbom_add_target target)
    cmake_parse_arguments(PARSE_ARGV 1 ARG
        "" "LICENSE_DECLARED;LICENSE_CONCLUDED;COPYRIGHT;PURL" "")
    _sbom_check_purl(sbom_add_target "${ARG_PURL}")
    set_target_properties(${target} PROPERTIES
        SBOM_REPO               "${PROJECT_NAME}"
        SBOM_VERSION            "${PROJECT_VERSION}"
        SBOM_LICENSE_DECLARED   "${ARG_LICENSE_DECLARED}"
        SBOM_LICENSE_CONCLUDED  "${ARG_LICENSE_CONCLUDED}"
        SBOM_COPYRIGHT          "${ARG_COPYRIGHT}"
        SBOM_PURL               "${ARG_PURL}"
    )
    set_property(GLOBAL APPEND PROPERTY SBOM_TARGETS ${target})

    get_target_property(_links ${target} LINK_LIBRARIES)
    if(_links)
        foreach(_link IN LISTS _links)
            if(TARGET ${_link})
                get_target_property(_ext_doc ${_link} SBOM_SPDX_DOCUMENT)
                if(_ext_doc)
                    _sbom_register_external("${_link}" ${_ext_doc})
                endif()
            endif()
        endforeach()
    endif()
endfunction()

# 静的ライブラリターゲットに OSS メタデータを宣言する。
# このターゲットをリンクする成果物の SBOM に Package として埋め込まれ、
# STATIC_LINK Relationship が張られる。
function(sbom_describe_package target)
    cmake_parse_arguments(PARSE_ARGV 1 ARG
        "" "NAME;VERSION;LICENSE;SUPPLIER;PURL;CPE;DOWNLOAD" "")
    if(NOT ARG_NAME)
        message(FATAL_ERROR "sbom_describe_package: NAME is required")
    endif()
    set_target_properties(${target} PROPERTIES
        SBOM_REPO              "${PROJECT_NAME}"
        SBOM_VERSION           "${PROJECT_VERSION}"
        SBOM_DESCRIBE_NAME     "${ARG_NAME}"
        SBOM_DESCRIBE_VERSION  "${ARG_VERSION}"
        SBOM_DESCRIBE_LICENSE  "${ARG_LICENSE}"
        SBOM_DESCRIBE_SUPPLIER "${ARG_SUPPLIER}"
        SBOM_DESCRIBE_PURL     "${ARG_PURL}"
        SBOM_DESCRIBE_CPE      "${ARG_CPE}"
        SBOM_DESCRIBE_DOWNLOAD "${ARG_DOWNLOAD}"
    )
    set_property(GLOBAL APPEND PROPERTY SBOM_TARGETS ${target})
endfunction()

# 受領バイナリの IMPORTED ターゲットに受領 SBOM (SPDX 2.x) を紐付ける。
# SBOM は JSON (.spdx.json) / タグバリュー (.spdx) のどちらの形式でもよい
# (形式は生成器が中身から判別する)。同じドキュメントを両形式で受領した場合は
# 2 つ並べると、生成する SBOM の形式ごとに同じ形式の受領 SBOM を参照する。
function(sbom_declare_external target)
    cmake_parse_arguments(PARSE_ARGV 1 ARG "" "" "SPDX_DOCUMENT")
    if(NOT ARG_SPDX_DOCUMENT)
        message(FATAL_ERROR "sbom_declare_external: SPDX_DOCUMENT is required")
    endif()
    set_target_properties(${target} PROPERTIES
        SBOM_SPDX_DOCUMENT "${ARG_SPDX_DOCUMENT}")
endfunction()

# リンクグラフに現れない実行時ロード (LoadLibrary) のライブラリを宣言する。
# DLL とヘッダだけを受領し .lib が無い場合や、自前ビルドのプラグイン DLL を
# LoadLibrary でロードする場合、sbom_add_target の LINK_LIBRARIES 走査では
# 依存が拾えない — ここで明示宣言する。
#   TARGETS        * SBOM_SPDX_DOCUMENT プロパティ付きの受領ターゲット
#                    (Config.cmake が定義する INTERFACE IMPORTED 等)
#                    -> 受領 SBOM への参照になる
#                  * 自前ビルドの成果物ターゲット (sbom_add_target で登録
#                    される EXE/DLL) -> 生成されるリポジトリドキュメントへの
#                    参照になる (生成器側で解決)
#   SPDX_DOCUMENTS 受領 SBOM (SPDX 2.x の JSON / タグバリュー) のパス直接指定
#                  (ヘッダを target_include_directories で参照するだけで
#                  ターゲットが存在しない受領形態向け)。複数のライブラリを
#                  並べられる。同じドキュメントの JSON 版とタグバリュー版は
#                  DocumentNamespace の一致で 1 組として扱われる
# いずれも ExternalDocumentRef + DYNAMIC_LINK
# (実行時ロードを示す RelationshipComment 付き) になる。
function(sbom_add_runtime_dependency target)
    cmake_parse_arguments(PARSE_ARGV 1 ARG "" "" "TARGETS;SPDX_DOCUMENTS")
    if(NOT ARG_TARGETS AND NOT ARG_SPDX_DOCUMENTS)
        message(FATAL_ERROR
            "sbom_add_runtime_dependency: TARGETS or SPDX_DOCUMENTS is required")
    endif()
    if(NOT TARGET ${target})
        message(FATAL_ERROR
            "sbom_add_runtime_dependency: no such target '${target}'")
    endif()
    foreach(_dep IN LISTS ARG_TARGETS)
        if(NOT TARGET ${_dep})
            message(FATAL_ERROR
                "sbom_add_runtime_dependency: no such target '${_dep}'")
        endif()
        get_target_property(_ext_doc ${_dep} SBOM_SPDX_DOCUMENT)
        if(_ext_doc)
            # 受領ライブラリ: 受領 SBOM を externals として収集
            _sbom_register_external("${_dep}" ${_ext_doc})
        else()
            # 自前ビルドのターゲットは生成器が manifest の targets から解決する。
            # IMPORTED (受領バイナリ) なのに受領 SBOM が無いのは宣言漏れ。
            get_target_property(_imported ${_dep} IMPORTED)
            if(_imported)
                message(FATAL_ERROR
                    "sbom_add_runtime_dependency: imported target '${_dep}' has "
                    "no SBOM_SPDX_DOCUMENT property (set it in its Config.cmake "
                    "or with sbom_declare_external)")
            endif()
        endif()
        set_property(TARGET ${target} APPEND PROPERTY SBOM_RUNTIME_DEPS "${_dep}")
    endforeach()
    foreach(_doc IN LISTS ARG_SPDX_DOCUMENTS)
        if(NOT EXISTS "${_doc}")
            message(FATAL_ERROR
                "sbom_add_runtime_dependency: SPDX document not found: ${_doc}")
        endif()
        # externals のキーは manifest 内で一意ならよい — ファイル名を使う
        # (SBOM 上の名前は受領 SBOM の documentDescribes から解決される)
        get_filename_component(_name "${_doc}" NAME)
        _sbom_register_external("${_name}" "${_doc}")
        set_property(TARGET ${target} APPEND PROPERTY SBOM_RUNTIME_DEPS "${_name}")
    endforeach()
endfunction()

# 独自ライセンス (LicenseRef-*) を定義する。プロプライエタリライセンス等、
# SPDX License List に無いライセンスに使う。参照するドキュメントに
# hasExtractedLicensingInfos として本文ごと埋め込まれる。
function(sbom_define_license)
    cmake_parse_arguments(PARSE_ARGV 0 ARG "" "ID;NAME;TEXT;TEXT_FILE" "")
    if(NOT ARG_ID)
        message(FATAL_ERROR "sbom_define_license: ID is required")
    endif()
    if(NOT ARG_ID MATCHES "^LicenseRef-[A-Za-z0-9.\\-]+$")
        message(FATAL_ERROR
            "sbom_define_license: ID must match 'LicenseRef-[A-Za-z0-9.-]+' (got '${ARG_ID}')")
    endif()
    if(ARG_TEXT_FILE)
        file(READ "${ARG_TEXT_FILE}" ARG_TEXT)
    endif()
    if(NOT ARG_TEXT)
        message(FATAL_ERROR "sbom_define_license: TEXT or TEXT_FILE is required")
    endif()
    set_property(GLOBAL APPEND PROPERTY SBOM_LICENSES "${ARG_ID}")
    set_property(GLOBAL PROPERTY "SBOM_LICENSE_NAME_${ARG_ID}" "${ARG_NAME}")
    set_property(GLOBAL PROPERTY "SBOM_LICENSE_TEXT_${ARG_ID}" "${ARG_TEXT}")
endfunction()

# 「用途による組み合わせ」= 製品を定義する。製品ごとに、構成リポジトリの
# SBOM を ExternalDocumentRef で束ねる製品 SBOM が生成される。
#
# ROOT_TARGETS には自前ビルドの成果物ターゲットに加え、受領バイナリの
# IMPORTED ターゲット (SBOM_SPDX_DOCUMENT 付き) も並べられる — リンクも
# 実行時ロードもしないが製品に同梱する実行ファイル等がこれにあたる。
# リンクグラフに現れないため sbom_add_target の走査では拾えないので、
# ここで externals として収集する。
#
# 注意: IMPORTED ターゲットは GLOBAL を付けない限りディレクトリスコープ
# なので、この関数を呼ぶスコープから見えている必要がある
# (add_executable(... IMPORTED GLOBAL) + トップレベルでの find_package)。
function(sbom_add_product)
    cmake_parse_arguments(PARSE_ARGV 0 ARG "" "NAME;VERSION;PURL" "ROOT_TARGETS")
    if(NOT ARG_NAME OR NOT ARG_ROOT_TARGETS)
        message(FATAL_ERROR "sbom_add_product: NAME and ROOT_TARGETS are required")
    endif()
    _sbom_check_purl(sbom_add_product "${ARG_PURL}")
    if(NOT ARG_VERSION)
        set(ARG_VERSION "0")
    endif()

    # ---- ルート構成要素の解決 --------------------------------------------
    get_property(_known_externals GLOBAL PROPERTY SBOM_EXTERNALS)
    set(_external_keys "")
    foreach(_known IN LISTS _known_externals)
        string(REPLACE "|" ";" _parts "${_known}")
        list(GET _parts 0 _key)
        list(APPEND _external_keys "${_key}")
    endforeach()

    foreach(_root IN LISTS ARG_ROOT_TARGETS)
        if(TARGET ${_root})
            # 受領バイナリなら受領 SBOM を externals として登録する。
            # 自前ビルドの成果物は sbom_add_target 済みなので何もしない。
            get_target_property(_ext_doc ${_root} SBOM_SPDX_DOCUMENT)
            if(_ext_doc)
                _sbom_register_external("${_root}" ${_ext_doc})
            endif()
        elseif(NOT "${_root}" IN_LIST _external_keys)
            message(FATAL_ERROR
                "sbom_add_product: product '${ARG_NAME}' root target '${_root}' "
                "is not a target visible here and is not a registered received "
                "SBOM. If it is a received binary, define it with "
                "add_executable/add_library(... IMPORTED GLOBAL) and call "
                "find_package() before sbom_add_product (IMPORTED targets are "
                "directory-scoped without GLOBAL).")
        endif()
    endforeach()
    string(REPLACE ";" "," _roots "${ARG_ROOT_TARGETS}")
    set_property(GLOBAL APPEND PROPERTY SBOM_PRODUCTS
        "${ARG_NAME}|${ARG_VERSION}|${_roots}")
    # purl は "|" 区切りに混ぜず製品名キーの別プロパティに持つ
    set_property(GLOBAL PROPERTY "SBOM_PRODUCT_PURL_${ARG_NAME}" "${ARG_PURL}")
endfunction()

# Qt インストールの sbom ディレクトリを探す (Qt6_DIR から導出 + フォールバック)
function(_sbom_find_qt_sbom_dir out_var)
    set(_candidates "")
    if(Qt6_DIR)
        # <prefix>/lib/cmake/Qt6 -> <prefix>/sbom
        get_filename_component(_qt_prefix "${Qt6_DIR}/../../.." ABSOLUTE)
        list(APPEND _candidates "${_qt_prefix}/sbom")
    endif()
    foreach(_prefix IN LISTS CMAKE_PREFIX_PATH)
        list(APPEND _candidates "${_prefix}/sbom")
    endforeach()
    foreach(_dir IN LISTS _candidates)
        if(IS_DIRECTORY "${_dir}")
            set(${out_var} "${_dir}" PARENT_SCOPE)
            return()
        endif()
    endforeach()
    set(${out_var} "" PARENT_SCOPE)
endfunction()

# JSON 文字列リストを組み立てるヘルパ: "a","b","c"
function(_sbom_json_string_list out_var)
    set(_items "")
    foreach(_item IN LISTS ARGN)
        list(APPEND _items "\"${_item}\"")
    endforeach()
    list(JOIN _items ", " _joined)
    set(${out_var} "${_joined}" PARENT_SCOPE)
endfunction()

# 全登録情報からマニフェスト JSON を生成し、`sbom` カスタムターゲットを定義する
function(sbom_finalize)
    cmake_parse_arguments(PARSE_ARGV 0 ARG
        "" "SUPPLIER;SUPPLIER_URL;NAMESPACE_BASE;OUTPUT_DIR;QT_SBOM_DIR;PURL_NAMESPACE" "")

    if(NOT ARG_SUPPLIER)
        message(FATAL_ERROR "sbom_finalize: SUPPLIER is required")
    endif()
    if(NOT ARG_NAMESPACE_BASE)
        if(NOT ARG_SUPPLIER_URL)
            message(FATAL_ERROR "sbom_finalize: SUPPLIER_URL or NAMESPACE_BASE is required")
        endif()
        set(ARG_NAMESPACE_BASE "${ARG_SUPPLIER_URL}/spdxdocs")
    endif()
    if(NOT ARG_OUTPUT_DIR)
        set(ARG_OUTPUT_DIR "${CMAKE_BINARY_DIR}/sbom")
    endif()
    if(NOT ARG_QT_SBOM_DIR)
        _sbom_find_qt_sbom_dir(ARG_QT_SBOM_DIR)
    endif()
    _sbom_json_escape(_purl_namespace "${ARG_PURL_NAMESPACE}")

    get_property(_targets GLOBAL PROPERTY SBOM_TARGETS)
    if(NOT _targets)
        message(WARNING "sbom_finalize: no targets registered — skipping SBOM setup")
        return()
    endif()

    # ---- externals (sbom_add_target で収集済み) --------------------------
    set(_external_entries "")
    set(_seen_externals "")
    get_property(_externals GLOBAL PROPERTY SBOM_EXTERNALS)
    foreach(_external IN LISTS _externals)
        string(REPLACE "|" ";" _parts "${_external}")
        list(POP_FRONT _parts _ext_name)
        if(NOT "${_ext_name}" IN_LIST _seen_externals)
            list(APPEND _seen_externals "${_ext_name}")
            _sbom_json_string_list(_ext_docs_json ${_parts})
            string(APPEND _external_entries
                "    \"${_ext_name}\": { \"spdx_document\": [${_ext_docs_json}] },\n")
        endif()
    endforeach()

    # ---- targets ---------------------------------------------------------
    set(_target_entries "")
    set(_artifact_targets "")

    foreach(_tgt IN LISTS _targets)
        get_target_property(_type ${_tgt} TYPE)
        get_target_property(_repo ${_tgt} SBOM_REPO)
        get_target_property(_version ${_tgt} SBOM_VERSION)

        # 直接リンクのみを記録する (推移的依存は SBOM の連鎖で辿れる)
        get_target_property(_links ${_tgt} LINK_LIBRARIES)
        if(NOT _links)
            set(_links "")
        endif()

        # 実行時ロード (LoadLibrary) の依存 — ヘッダ取り込みのため
        # target_link_libraries されていてもリンク時依存ではないので
        # links から除外し、runtime_deps として別枠で記録する
        get_target_property(_runtime_deps ${_tgt} SBOM_RUNTIME_DEPS)
        set(_runtime_field "")
        if(_runtime_deps)
            if(_links)
                list(REMOVE_ITEM _links ${_runtime_deps})
            endif()
            _sbom_json_string_list(_runtime_json ${_runtime_deps})
            set(_runtime_field "      \"runtime_deps\": [${_runtime_json}],\n")
        endif()

        _sbom_json_string_list(_links_json ${_links})

        if(_type STREQUAL "STATIC_LIBRARY")
            get_target_property(_d_name ${_tgt} SBOM_DESCRIBE_NAME)
            set(_describe "")
            if(_d_name)
                get_target_property(_d_version  ${_tgt} SBOM_DESCRIBE_VERSION)
                get_target_property(_d_license  ${_tgt} SBOM_DESCRIBE_LICENSE)
                get_target_property(_d_supplier ${_tgt} SBOM_DESCRIBE_SUPPLIER)
                get_target_property(_d_purl     ${_tgt} SBOM_DESCRIBE_PURL)
                get_target_property(_d_cpe      ${_tgt} SBOM_DESCRIBE_CPE)
                get_target_property(_d_download ${_tgt} SBOM_DESCRIBE_DOWNLOAD)
                set(_describe ",\n      \"describe\": {\n")
                string(APPEND _describe "        \"name\": \"${_d_name}\"")
                foreach(_pair
                        "version|${_d_version}" "license|${_d_license}"
                        "supplier|${_d_supplier}" "purl|${_d_purl}"
                        "cpe|${_d_cpe}"
                        "download|${_d_download}")
                    string(REPLACE "|" ";" _pair "${_pair}")
                    list(GET _pair 0 _key)
                    list(GET _pair 1 _value)
                    if(_value)
                        string(APPEND _describe ",\n        \"${_key}\": \"${_value}\"")
                    endif()
                endforeach()
                string(APPEND _describe "\n      }")
            endif()
            string(APPEND _target_entries
                "    {\n"
                "      \"name\": \"${_tgt}\",\n"
                "      \"type\": \"${_type}\",\n"
                "      \"repo\": \"${_repo}\",\n"
                "      \"version\": \"${_version}\",\n"
                "      \"links\": [${_links_json}]${_describe}\n"
                "    },\n")
        else()
            # ライセンス / 著作権 (指定時のみ出力。省略時は NOASSERTION になる)
            set(_license_fields "")
            get_target_property(_lic_declared  ${_tgt} SBOM_LICENSE_DECLARED)
            get_target_property(_lic_concluded ${_tgt} SBOM_LICENSE_CONCLUDED)
            get_target_property(_copyright     ${_tgt} SBOM_COPYRIGHT)
            if(_lic_declared)
                _sbom_json_escape(_value "${_lic_declared}")
                string(APPEND _license_fields
                    "      \"license_declared\": \"${_value}\",\n")
            endif()
            if(_lic_concluded)
                _sbom_json_escape(_value "${_lic_concluded}")
                string(APPEND _license_fields
                    "      \"license_concluded\": \"${_value}\",\n")
            endif()
            if(_copyright)
                _sbom_json_escape(_value "${_copyright}")
                string(APPEND _license_fields
                    "      \"copyright\": \"${_value}\",\n")
            endif()
            get_target_property(_purl ${_tgt} SBOM_PURL)
            if(_purl)
                _sbom_json_escape(_value "${_purl}")
                string(APPEND _license_fields
                    "      \"purl\": \"${_value}\",\n")
            endif()

            # EXE / DLL: 出力ファイルは generate 段階のジェネレータ式で解決
            string(APPEND _target_entries
                "    {\n"
                "      \"name\": \"${_tgt}\",\n"
                "      \"type\": \"${_type}\",\n"
                "      \"repo\": \"${_repo}\",\n"
                "      \"version\": \"${_version}\",\n"
                "${_license_fields}"
                "${_runtime_field}"
                "      \"file\": \"$<TARGET_FILE:${_tgt}>\",\n"
                "      \"links\": [${_links_json}]\n"
                "    },\n")
            list(APPEND _artifact_targets ${_tgt})
        endif()
    endforeach()

    # ---- licenses (独自ライセンス定義) ------------------------------------
    set(_license_entries "")
    get_property(_license_ids GLOBAL PROPERTY SBOM_LICENSES)
    if(_license_ids)
        list(REMOVE_DUPLICATES _license_ids)
    endif()
    foreach(_lic_id IN LISTS _license_ids)
        get_property(_lic_name GLOBAL PROPERTY "SBOM_LICENSE_NAME_${_lic_id}")
        get_property(_lic_text GLOBAL PROPERTY "SBOM_LICENSE_TEXT_${_lic_id}")
        _sbom_json_escape(_lic_text "${_lic_text}")
        string(APPEND _license_entries
            "    {\n"
            "      \"id\": \"${_lic_id}\",\n")
        if(_lic_name)
            _sbom_json_escape(_lic_name "${_lic_name}")
            string(APPEND _license_entries
                "      \"name\": \"${_lic_name}\",\n")
        endif()
        string(APPEND _license_entries
            "      \"text\": \"${_lic_text}\"\n"
            "    },\n")
    endforeach()

    # ---- products --------------------------------------------------------
    set(_product_entries "")
    get_property(_products GLOBAL PROPERTY SBOM_PRODUCTS)
    foreach(_product IN LISTS _products)
        string(REPLACE "|" ";" _parts "${_product}")
        list(GET _parts 0 _p_name)
        list(GET _parts 1 _p_version)
        list(GET _parts 2 _p_roots)
        string(REPLACE "," ";" _p_roots "${_p_roots}")
        _sbom_json_string_list(_roots_json ${_p_roots})
        get_property(_p_purl GLOBAL PROPERTY "SBOM_PRODUCT_PURL_${_p_name}")
        set(_p_purl_field "")
        if(_p_purl)
            _sbom_json_escape(_p_purl "${_p_purl}")
            set(_p_purl_field " \"purl\": \"${_p_purl}\",")
        endif()
        string(APPEND _product_entries
            "    { \"name\": \"${_p_name}\", \"version\": \"${_p_version}\","
            "${_p_purl_field}"
            " \"root_targets\": [${_roots_json}] },\n")
    endforeach()

    # ---- manifest 書き出し (末尾カンマを除去して結合) ----------------------
    string(REGEX REPLACE ",\n$" "\n" _target_entries "${_target_entries}")
    string(REGEX REPLACE ",\n$" "\n" _product_entries "${_product_entries}")
    string(REGEX REPLACE ",\n$" "\n" _external_entries "${_external_entries}")
    string(REGEX REPLACE ",\n$" "\n" _license_entries "${_license_entries}")

    set(_manifest_content "")
    string(APPEND _manifest_content
        "{\n"
        "  \"qt_sbom_dir\": \"${ARG_QT_SBOM_DIR}\",\n"
        "  \"supplier\": \"${ARG_SUPPLIER}\",\n"
        "  \"supplier_url\": \"${ARG_SUPPLIER_URL}\",\n"
        "  \"namespace_base\": \"${ARG_NAMESPACE_BASE}\",\n"
        "  \"build_id\": \"${SBOM_BUILD_ID}\",\n"
        "  \"purl_namespace\": \"${_purl_namespace}\",\n"
        "  \"licenses\": [\n${_license_entries}  ],\n"
        "  \"targets\": [\n${_target_entries}  ],\n"
        "  \"externals\": {\n${_external_entries}  },\n"
        "  \"products\": [\n${_product_entries}  ]\n"
        "}\n")

    set(_manifest_file "${CMAKE_BINARY_DIR}/sbom_manifest.json")
    file(GENERATE OUTPUT "${_manifest_file}" CONTENT "${_manifest_content}")

    # ---- sbom カスタムターゲット -----------------------------------------
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    get_filename_component(_script
        "${_SBOM_MODULE_DIR}/../scripts/generate_sbom.py" ABSOLUTE)

    # 全成果物のビルド完了に依存させる (古いバイナリのチェックサム化を防ぐ)
    add_custom_target(sbom
        COMMAND "${Python3_EXECUTABLE}" "${_script}"
                --manifest "${_manifest_file}"
                --out-dir "${ARG_OUTPUT_DIR}"
        DEPENDS ${_artifact_targets}
        COMMENT "Generating SPDX 2.3 SBOM documents (JSON + tag:value) into ${ARG_OUTPUT_DIR}"
        VERBATIM
    )

    message(STATUS "SBOM: ${CMAKE_BINARY_DIR} -> ${ARG_OUTPUT_DIR} "
                   "(qt_sbom_dir='${ARG_QT_SBOM_DIR}', build_id='${SBOM_BUILD_ID}')")
endfunction()
