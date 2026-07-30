# dynlib の「他社側」ビルドを模擬する独立プロジェクト。
# 本体のスーパービルドには含めない — 一度ビルドして生成物 (dynlib.dll) を
# ../bin に配置し、以後は受領バイナリとしてのみ扱う。
# .lib は「受領しない」想定なので配布物に含めない (LoadLibrary 専用)。
cmake_minimum_required(VERSION 3.21)
project(dynlib VERSION 0.5.0 LANGUAGES CXX)

add_library(dynlib SHARED dynlib.cpp)
