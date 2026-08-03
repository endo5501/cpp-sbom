#include "pluginlib.h"

#include <QString>

int pluginlib_process(int value)
{
    // Qt6::Core を使う実装 (SBOM 上で qtbase への DYNAMIC_LINK が張られる)
    const QString text = QString::number(value);
    return text.toInt() * 10 + 1;
}
