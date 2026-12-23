import QtQuick
import QtQuick.Layouts
import Style 1.0

import "../Controls2/TextTypes"

CaptionTextType {
    required property int latency

    visible: Qt.platform.os === "windows"
    Layout.maximumWidth: 100
    horizontalAlignment: Text.AlignRight
    color: AmneziaStyle.color.textSecondary
    text: {
        if (latency === -3) return "—"
        if (latency === -2) return "…"
        if (latency === -1) return qsTr("No reply")
        const result = qsTr("%1 ms").arg(latency)
        return ConnectionController.isConnected ? result + "\n" + qsTr("VPN on") : result
    }
}
