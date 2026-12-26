#pragma once

#include "../../../daemon/daemonerrors.h"
#include <QStringList>
#include <memory>

template<typename Driver, typename Create>
DaemonError configureAppSplit(std::unique_ptr<Driver> &driver, const QStringList &apps,
                              int internetIndex, int vpnIndex, Create create)
{
    auto clear = [&] {
        if (driver) driver->stop();
        driver.reset();
    };
    if (apps.isEmpty()) {
        clear();
        return DaemonError::ERROR_NONE;
    }
    if (!driver) driver = create();
    if (!driver) return DaemonError::ERROR_SPLIT_TUNNEL_INIT_FAILURE;
    if (!driver->start(internetIndex, vpnIndex)) {
        clear();
        return DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE;
    }
    if (!driver->excludeApps(apps)) {
        clear();
        return DaemonError::ERROR_SPLIT_TUNNEL_EXCLUDE_FAILURE;
    }
    if (!driver->isRunning()) {
        clear();
        return DaemonError::ERROR_SPLIT_TUNNEL_START_FAILURE;
    }
    return DaemonError::ERROR_NONE;
}
