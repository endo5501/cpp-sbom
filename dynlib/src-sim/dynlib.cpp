/* dynlib の「他社側」実装 (模擬)。利用側は .lib 無しで GetProcAddress する
 * ため、ヘッダには import 宣言が無く、ここで直接 export する。 */

extern "C" {

__declspec(dllexport) const char *dynlib_version(void)
{
    return "0.5.0";
}

__declspec(dllexport) int dynlib_scale(int value, int factor)
{
    return value * factor;
}

}
