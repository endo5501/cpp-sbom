# 自社 EXE: Qt6::Core + Qt6::Widgets + Qt6::Network + corelib + gui2lib + vendorlib を利用。
# さらに dynlib (DLL + ヘッダのみ受領・.lib 無し) と pluginlib (自前ビルドの
# プラグイン DLL) を LoadLibrary で実行時ロードする。
cmake_minimum_required(VERSION 3.21)
project(app2 VERSION 2.0.0 LANGUAGES CXX)

find_package(Qt6 REQUIRED COMPONENTS Core Widgets Network)
find_package(Vendorlib REQUIRED)
find_package(Dynlib REQUIRED)

add_executable(app2 src/main.cpp)
target_link_libraries(app2 PRIVATE
    Qt6::Core
    Qt6::Widgets
    Qt6::Network
    corelib
    gui2lib
    Vendorlib::vendorlib
    Dynlib::dynlib      # INTERFACE IMPORTED — ヘッダの include パスのみ (リンクしない)
)

# pluginlib は自前ビルドだがリンクしない (LoadLibrary)。import リンクを作らない
# ようヘッダの include パスだけを取り込み、DLL のビルド順だけを保証する
target_include_directories(app2 PRIVATE
    $<TARGET_PROPERTY:pluginlib,INTERFACE_INCLUDE_DIRECTORIES>)
add_dependencies(app2 pluginlib)

if(COMMAND sbom_add_target)
    sbom_add_target(app2
        LICENSE_DECLARED  "LicenseRef-MyCompany-Proprietary"
        LICENSE_CONCLUDED "LicenseRef-MyCompany-Proprietary"
        COPYRIGHT         "Copyright (c) 2026 Example Corp"
    )
    # dynlib (受領) / pluginlib (自前) はリンクグラフに現れない (LoadLibrary) —
    # 実行時依存として明示宣言する
    sbom_add_runtime_dependency(app2 TARGETS Dynlib::dynlib pluginlib)
endif()
