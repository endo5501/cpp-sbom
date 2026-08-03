#pragma once

/* 自社ビルドのプラグイン DLL。利用側 (app2) はリンクせず LoadLibrary で
 * pluginlib.dll をロードし、GetProcAddress で以下の関数ポインタ型に取得する。
 * (import 宣言はエクスポート側ビルドのみが使う) */

#if defined(PLUGINLIB_LIBRARY)
#  define PLUGINLIB_EXPORT __declspec(dllexport)
#else
#  define PLUGINLIB_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

PLUGINLIB_EXPORT int pluginlib_process(int value);

typedef int (*pluginlib_process_fn)(int value);

#ifdef __cplusplus
}
#endif
