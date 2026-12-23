import QtQuick
import QtQuick.Layouts

import "./"
import "../Controls2"
import "../Components"

PageType {
    FlickableType {
        anchors.top: parent.top
        contentHeight: content.implicitHeight

        ColumnLayout {
            id: content

            width: parent.width
            spacing: 0

            NavigationBarType {
                Layout.fillWidth: true
                title: qsTranslate("RouteSyncSettings", "List updates")
            }

            RouteSyncSettings {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 24
            }
        }
    }
}
