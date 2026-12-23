import QtQuick

import "../Controls2"

ButtonType {
    id: root

    required property bool listOpen
    readonly property bool connected: ConnectionController.isConnected
    readonly property bool permitted: !ConnectionController.isConnectionInProgress
                                      && (connected || !SettingsController.isKillSwitchEnabled || !SettingsController.strictKillSwitchEnabled)
    property bool ready: false

    function updateView(force) {
        if (ready && Qt.platform.os === "windows")
            ServersModel.setPingView(root, listOpen, connected, permitted, force)
    }

    visible: Qt.platform.os === "windows"
    enabled: permitted
    size: ButtonType.Small
    variant: ButtonType.Text
    text: qsTr("Refresh ping")

    onClicked: updateView(true)
    onListOpenChanged: updateView(false)
    onPermittedChanged: updateView(false)
    onConnectedChanged: updateView(false)
    Component.onCompleted: {
        ready = true
        updateView(false)
    }
    Component.onDestruction: {
        if (Qt.platform.os === "windows" && typeof ServersModel !== "undefined" && ServersModel)
            ServersModel.setPingView(root, false, false, false, false)
    }
}
