# 自社プラグイン DLL: app2 がリンクせず LoadLibrary で実行時ロードする。
# 受領ライブラリ (dynlib) と違い自前ビルドなので、SBOM は本ビルドが生成する
# リポジトリドキュメント (pluginlib-<version>.spdx{,.json}) になる。
cmake_minimum_required(VERSION 3.21)
project(pluginlib VERSION 0.3.0 LANGUAGES CXX)

find_package(Qt6 REQUIRED COMPONENTS Core)

add_library(pluginlib SHARED
    src/pluginlib.h
    src/pluginlib.cpp
)
target_compile_definitions(pluginlib PRIVATE PLUGINLIB_LIBRARY)
target_include_directories(pluginlib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(pluginlib PRIVATE Qt6::Core)

if(COMMAND sbom_add_target)
    sbom_add_target(pluginlib
        LICENSE_DECLARED  "LicenseRef-MyCompany-Proprietary"
        LICENSE_CONCLUDED "LicenseRef-MyCompany-Proprietary"
        COPYRIGHT         "Copyright (c) 2026 Example Corp"
    )
endif()
