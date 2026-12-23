#pragma once

#include <QDebug>
#include <QElapsedTimer>

inline void recordConnectionStage(const char *stage, qsizetype count = -1)
{
    QElapsedTimer timestamp;
    timestamp.start();
    qDebug() << "VPN timing" << stage << timestamp.msecsSinceReference() << count;
}
