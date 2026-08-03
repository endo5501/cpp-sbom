#include <QApplication>
#include <QHostAddress>

#include <corelib.h>
#include <gui2lib.h>
#include <vendorlib.h>
#include <dynlib.h>
#include <pluginlib.h>

#include <windows.h>

#include <cstdio>

// dynlib は .lib 無しで受領しているためリンクせず、実行時にロードする
static int dynlibScale(int value, int factor)
{
    const HMODULE mod = ::LoadLibraryW(L"dynlib.dll");
    if (mod == nullptr)
        return -1;
    const auto scale = reinterpret_cast<dynlib_scale_fn>(
        ::GetProcAddress(mod, "dynlib_scale"));
    const int result = (scale != nullptr) ? scale(value, factor) : -1;
    ::FreeLibrary(mod);
    return result;
}

// pluginlib は自前ビルドの DLL だがプラグインとしてリンクせず、実行時にロードする
static int pluginProcess(int value)
{
    const HMODULE mod = ::LoadLibraryW(L"pluginlib.dll");
    if (mod == nullptr)
        return -1;
    const auto process = reinterpret_cast<pluginlib_process_fn>(
        ::GetProcAddress(mod, "pluginlib_process"));
    const int result = (process != nullptr) ? process(value) : -1;
    ::FreeLibrary(mod);
    return result;
}

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);

    const QString info = corelibInfo();
    const QString decoded = gui2libDecodeLatin1(QByteArrayLiteral("app2"));
    const QHostAddress addr(QStringLiteral("127.0.0.1"));

    std::printf("app2: %s / decoded=%s / addr=%s / vendorlib_add(2,3)=%d"
                " / dynlib_scale(6,7)=%d / pluginlib_process(4)=%d\n",
                qPrintable(info), qPrintable(decoded),
                qPrintable(addr.toString()), vendorlib_add(2, 3),
                dynlibScale(6, 7), pluginProcess(4));
    return 0;
}
