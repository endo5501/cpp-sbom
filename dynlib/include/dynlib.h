#pragma once

/* 他社から受領した「DLL + ヘッダのみ」のライブラリ (模擬)。
 * .lib は受領していないため import 宣言は無い — 利用側は LoadLibrary で
 * dynlib.dll をロードし、GetProcAddress で以下の関数ポインタ型に取得する。 */

#ifdef __cplusplus
extern "C" {
#endif

typedef const char *(*dynlib_version_fn)(void);
typedef int (*dynlib_scale_fn)(int value, int factor);

#ifdef __cplusplus
}
#endif
